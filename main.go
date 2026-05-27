package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	mdnsAddr        = "224.0.0.251:5353"
	dnsTypeA        = 1
	dnsTypePTR      = 12
	dnsTypeTXT      = 16
	dnsTypeAAAA     = 28
	dnsTypeSRV      = 33
	dnsClassIN      = 1
	serviceEnumName = "_services._dns-sd._udp.local"
)

type options struct {
	targets      string
	ports        string
	timeout      time.Duration
	interval     time.Duration
	format       string
	includeEmpty bool
	verbose      bool
}

type scanner struct {
	targets ipFilter
	ports   portFilter
}

type ipFilter struct {
	any   bool
	nets  []*net.IPNet
	hosts map[string]struct{}
}

type portFilter struct {
	any    bool
	ranges [][2]int
}

type dnsQuestion struct {
	name  string
	qtype uint16
}

type dnsRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  any
}

type srvData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
}

type discovered struct {
	Services map[string]*serviceAsset `json:"services"`
	Answers  answerSet                `json:"answers"`
}

type serviceAsset struct {
	ServiceType string   `json:"service_type"`
	Protocol    string   `json:"protocol"`
	Port        int      `json:"port"`
	Name        string   `json:"name,omitempty"`
	IPv4        []string `json:"ipv4,omitempty"`
	IPv6        []string `json:"ipv6,omitempty"`
	Hostname    string   `json:"hostname,omitempty"`
	TTL         uint32   `json:"ttl,omitempty"`
	TXT         []string `json:"txt,omitempty"`
	Banner      string   `json:"banner,omitempty"`
}

type answerSet struct {
	PTR []string `json:"PTR,omitempty"`
}

func main() {
	var opt options
	flag.StringVar(&opt.targets, "targets", "0.0.0.0/0", "IPv4 targets to keep, comma separated CIDRs, ranges, or hosts")
	flag.StringVar(&opt.ports, "ports", "1-65535", "TCP/UDP service ports to keep, for example 80,443,5000-5010")
	flag.DurationVar(&opt.timeout, "timeout", 5*time.Second, "total mDNS discovery time")
	flag.DurationVar(&opt.interval, "interval", 800*time.Millisecond, "interval between query rounds")
	flag.StringVar(&opt.format, "format", "text", "output format: text or json")
	flag.BoolVar(&opt.includeEmpty, "include-empty", false, "print an empty result instead of exiting with code 2")
	flag.BoolVar(&opt.verbose, "v", false, "enable diagnostic logs")
	flag.Parse()

	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		flag.Usage()
		os.Exit(1)
	}

	targets, err := parseIPFilter(opt.targets)
	must(err)
	ports, err := parsePortFilter(opt.ports)
	must(err)

	s := &scanner{targets: targets, ports: ports}
	ctx, cancel := context.WithTimeout(context.Background(), opt.timeout)
	defer cancel()

	result, err := s.scan(ctx, opt.interval, opt.verbose)
	must(err)

	if len(result.Services) == 0 && !opt.includeEmpty {
		fmt.Fprintln(os.Stderr, "no matching mDNS assets found")
		os.Exit(2)
	}

	switch strings.ToLower(opt.format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		must(enc.Encode(result))
	case "text":
		printText(result)
	default:
		must(fmt.Errorf("unsupported format %q", opt.format))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func (s *scanner) scan(ctx context.Context, interval time.Duration, verbose bool) (*discovered, error) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	udpConn := conn.(*net.UDPConn)
	group, err := net.ResolveUDPAddr("udp4", mdnsAddr)
	if err != nil {
		return nil, err
	}

	result := &discovered{Services: make(map[string]*serviceAsset)}
	serviceTypes := map[string]struct{}{
		"_http._tcp.local":        {},
		"_https._tcp.local":       {},
		"_smb._tcp.local":         {},
		"_workstation._tcp.local": {},
		"_device-info._tcp.local": {},
		"_afpovertcp._tcp.local":  {},
		"_qdiscover._tcp.local":   {},
		serviceEnumName:           {},
	}
	queriedTypes := map[string]struct{}{}

	sendQueries := func() {
		questions := []dnsQuestion{{name: serviceEnumName, qtype: dnsTypePTR}}
		for typ := range serviceTypes {
			if typ == serviceEnumName {
				continue
			}
			if _, done := queriedTypes[typ]; !done {
				questions = append(questions, dnsQuestion{name: typ, qtype: dnsTypePTR})
				queriedTypes[typ] = struct{}{}
			}
		}
		msg, buildErr := buildQuery(questions)
		if buildErr != nil {
			if verbose {
				log.Println("build query:", buildErr)
			}
			return
		}
		if _, writeErr := udpConn.WriteToUDP(msg, group); writeErr != nil && verbose {
			log.Println("send query:", writeErr)
		}
	}

	sendQueries()
	tick := time.NewTicker(interval)
	defer tick.Stop()

	buf := make([]byte, 9000)
	for {
		select {
		case <-ctx.Done():
			return result, nil
		case <-tick.C:
			sendQueries()
		default:
			_ = udpConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, _, readErr := udpConn.ReadFromUDP(buf)
			if readErr != nil {
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return nil, readErr
			}
			msg, parseErr := parseMessage(buf[:n])
			if parseErr != nil {
				if verbose {
					log.Println("parse response:", parseErr)
				}
				continue
			}
			s.ingest(result, serviceTypes, msg)
		}
	}
}

func (s *scanner) ingest(result *discovered, serviceTypes map[string]struct{}, records []dnsRecord) {
	srvByInstance := map[string]srvData{}
	txtByInstance := map[string][]string{}
	ptrInstanceToType := map[string]string{}
	hostV4 := map[string][]string{}
	hostV6 := map[string][]string{}
	hostTTL := map[string]uint32{}

	for _, rr := range records {
		name := normalizeName(rr.Name)
		switch rr.Type {
		case dnsTypePTR:
			ptr, ok := rr.Data.(string)
			if !ok {
				continue
			}
			ptr = normalizeName(ptr)
			addUnique(&result.Answers.PTR, name)
			if name == serviceEnumName {
				serviceTypes[ptr] = struct{}{}
			}
			if isServiceType(name) {
				ptrInstanceToType[ptr] = name
			}
		case dnsTypeSRV:
			if srv, ok := rr.Data.(srvData); ok {
				srv.Target = normalizeName(srv.Target)
				srvByInstance[name] = srv
				hostTTL[srv.Target] = rr.TTL
			}
		case dnsTypeTXT:
			if txt, ok := rr.Data.([]string); ok {
				txtByInstance[name] = txt
			}
		case dnsTypeA:
			if ip, ok := rr.Data.(net.IP); ok {
				hostV4[name] = appendUniqueString(hostV4[name], ip.String())
				hostTTL[name] = rr.TTL
			}
		case dnsTypeAAAA:
			if ip, ok := rr.Data.(net.IP); ok {
				hostV6[name] = appendUniqueString(hostV6[name], ip.String())
				hostTTL[name] = rr.TTL
			}
		}
	}

	for instance, srv := range srvByInstance {
		v4 := filterIPs(hostV4[srv.Target], s.targets)
		v6 := hostV6[srv.Target]
		if len(v4) == 0 && !s.targets.any {
			continue
		}
		if !s.ports.contains(int(srv.Port)) {
			continue
		}
		serviceType := ptrInstanceToType[instance]
		proto := protocolFromType(serviceType)
		key := fmt.Sprintf("%d/%s %s %s", srv.Port, proto, labelFromType(serviceType), instance)
		asset := result.Services[key]
		if asset == nil {
			asset = &serviceAsset{ServiceType: serviceType, Protocol: proto, Port: int(srv.Port)}
			result.Services[key] = asset
		}
		asset.Name = instanceName(instance, serviceType)
		asset.Hostname = srv.Target
		asset.IPv4 = mergeStrings(asset.IPv4, v4)
		asset.IPv6 = mergeStrings(asset.IPv6, v6)
		asset.TTL = maxTTL(asset.TTL, hostTTL[srv.Target])
		asset.TXT = mergeStrings(asset.TXT, txtByInstance[instance])
		asset.Banner = banner(asset.TXT)
	}
}

func printText(result *discovered) {
	fmt.Println("services:")
	keys := make([]string, 0, len(result.Services))
	for key := range result.Services {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := result.Services[keys[i]], result.Services[keys[j]]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		asset := result.Services[key]
		fmt.Printf("%d/%s %s:\n", asset.Port, asset.Protocol, labelFromType(asset.ServiceType))
		if asset.Name != "" {
			fmt.Printf("Name=%s\n", asset.Name)
		}
		for _, ip := range asset.IPv4 {
			fmt.Printf("IPv4=%s\n", ip)
		}
		for _, ip := range asset.IPv6 {
			fmt.Printf("IPv6=%s\n", ip)
		}
		if asset.Hostname != "" {
			fmt.Printf("Hostname=%s\n", asset.Hostname)
		}
		if asset.TTL > 0 {
			fmt.Printf("TTL=%d\n", asset.TTL)
		}
		for _, item := range asset.TXT {
			fmt.Println(item)
		}
	}
	fmt.Println("answers:")
	fmt.Println("PTR:")
	sort.Strings(result.Answers.PTR)
	for _, ptr := range result.Answers.PTR {
		fmt.Println(ptr)
	}
}

func buildQuery(questions []dnsQuestion) ([]byte, error) {
	msg := make([]byte, 12)
	put16(msg[4:6], uint16(len(questions)))
	for _, q := range questions {
		encoded, err := encodeName(q.name)
		if err != nil {
			return nil, err
		}
		msg = append(msg, encoded...)
		msg = append(msg, 0, 0, 0, 0)
		put16(msg[len(msg)-4:len(msg)-2], q.qtype)
		put16(msg[len(msg)-2:], dnsClassIN)
	}
	return msg, nil
}

func parseMessage(b []byte) ([]dnsRecord, error) {
	if len(b) < 12 {
		return nil, errors.New("short dns message")
	}
	qd := int(read16(b[4:6]))
	an := int(read16(b[6:8]))
	ns := int(read16(b[8:10]))
	ar := int(read16(b[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		_, off, err = readName(b, off)
		if err != nil {
			return nil, err
		}
		if off+4 > len(b) {
			return nil, errors.New("short question")
		}
		off += 4
	}
	records := make([]dnsRecord, 0, an+ns+ar)
	for i := 0; i < an+ns+ar; i++ {
		rr, next, err := readRecord(b, off)
		if err != nil {
			return records, err
		}
		records = append(records, rr)
		off = next
	}
	return records, nil
}

func readRecord(b []byte, off int) (dnsRecord, int, error) {
	name, off, err := readName(b, off)
	if err != nil {
		return dnsRecord{}, off, err
	}
	if off+10 > len(b) {
		return dnsRecord{}, off, errors.New("short resource record")
	}
	typ := read16(b[off : off+2])
	class := read16(b[off+2 : off+4])
	ttl := read32(b[off+4 : off+8])
	rdLen := int(read16(b[off+8 : off+10]))
	off += 10
	end := off + rdLen
	if end > len(b) {
		return dnsRecord{}, off, errors.New("short rdata")
	}
	rr := dnsRecord{Name: name, Type: typ, Class: class, TTL: ttl}
	switch typ {
	case dnsTypePTR:
		ptr, _, err := readName(b, off)
		if err != nil {
			return dnsRecord{}, off, err
		}
		rr.Data = ptr
	case dnsTypeSRV:
		if rdLen < 6 {
			return dnsRecord{}, off, errors.New("short srv rdata")
		}
		target, _, err := readName(b, off+6)
		if err != nil {
			return dnsRecord{}, off, err
		}
		rr.Data = srvData{
			Priority: read16(b[off : off+2]),
			Weight:   read16(b[off+2 : off+4]),
			Port:     read16(b[off+4 : off+6]),
			Target:   target,
		}
	case dnsTypeTXT:
		rr.Data = readTXT(b[off:end])
	case dnsTypeA:
		if rdLen == net.IPv4len {
			rr.Data = net.IPv4(b[off], b[off+1], b[off+2], b[off+3])
		}
	case dnsTypeAAAA:
		if rdLen == net.IPv6len {
			rr.Data = net.IP(append([]byte(nil), b[off:end]...))
		}
	}
	return rr, end, nil
}

func readName(b []byte, off int) (string, int, error) {
	var labels []string
	orig := off
	jumped := false
	seen := map[int]struct{}{}
	for {
		if off >= len(b) {
			return "", off, errors.New("name exceeds message")
		}
		l := int(b[off])
		if l&0xC0 == 0xC0 {
			if off+1 >= len(b) {
				return "", off, errors.New("short compression pointer")
			}
			ptr := ((l & 0x3F) << 8) | int(b[off+1])
			if _, ok := seen[ptr]; ok {
				return "", off, errors.New("compression pointer loop")
			}
			seen[ptr] = struct{}{}
			if !jumped {
				orig = off + 2
			}
			off = ptr
			jumped = true
			continue
		}
		if l&0xC0 != 0 {
			return "", off, errors.New("unsupported label encoding")
		}
		off++
		if l == 0 {
			if jumped {
				return strings.Join(labels, "."), orig, nil
			}
			return strings.Join(labels, "."), off, nil
		}
		if off+l > len(b) {
			return "", off, errors.New("short label")
		}
		labels = append(labels, string(b[off:off+l]))
		off += l
	}
}

func readTXT(b []byte) []string {
	var out []string
	for len(b) > 0 {
		l := int(b[0])
		b = b[1:]
		if l > len(b) {
			break
		}
		if l > 0 {
			out = append(out, string(b[:l]))
		}
		b = b[l:]
	}
	return out
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}, nil
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 {
			return nil, fmt.Errorf("dns label too long: %s", label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

func parseIPFilter(raw string) (ipFilter, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0.0.0.0/0" || raw == "any" {
		return ipFilter{any: true, hosts: map[string]struct{}{}}, nil
	}
	f := ipFilter{hosts: map[string]struct{}{}}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			_, n, err := net.ParseCIDR(item)
			if err != nil {
				return f, err
			}
			f.nets = append(f.nets, n)
			continue
		}
		if strings.Contains(item, "-") {
			parts := strings.SplitN(item, "-", 2)
			start := net.ParseIP(strings.TrimSpace(parts[0])).To4()
			end := net.ParseIP(strings.TrimSpace(parts[1])).To4()
			if start == nil || end == nil {
				return f, fmt.Errorf("invalid IPv4 range %q", item)
			}
			startN, endN := ip4ToUint(start), ip4ToUint(end)
			if startN > endN {
				return f, fmt.Errorf("invalid descending IPv4 range %q", item)
			}
			for n := startN; n <= endN; n++ {
				f.hosts[uintToIP4(n).String()] = struct{}{}
				if n == ^uint32(0) {
					break
				}
			}
			continue
		}
		ip := net.ParseIP(item).To4()
		if ip == nil {
			return f, fmt.Errorf("invalid IPv4 target %q", item)
		}
		f.hosts[ip.String()] = struct{}{}
	}
	return f, nil
}

func parsePortFilter(raw string) (portFilter, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "any" || raw == "1-65535" {
		return portFilter{any: true}, nil
	}
	var f portFilter
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		lo, hi := 0, 0
		if strings.Contains(item, "-") {
			parts := strings.SplitN(item, "-", 2)
			var err error
			lo, err = strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil {
				return f, err
			}
			hi, err = strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return f, err
			}
		} else {
			p, err := strconv.Atoi(item)
			if err != nil {
				return f, err
			}
			lo, hi = p, p
		}
		if lo < 1 || hi > 65535 || lo > hi {
			return f, fmt.Errorf("invalid port range %q", item)
		}
		f.ranges = append(f.ranges, [2]int{lo, hi})
	}
	return f, nil
}

func (f portFilter) contains(port int) bool {
	if f.any {
		return true
	}
	for _, r := range f.ranges {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

func filterIPs(ips []string, f ipFilter) []string {
	if f.any {
		return uniqueSorted(ips)
	}
	var out []string
	for _, raw := range ips {
		ip := net.ParseIP(raw).To4()
		if ip == nil {
			continue
		}
		if _, ok := f.hosts[ip.String()]; ok {
			out = append(out, ip.String())
			continue
		}
		for _, n := range f.nets {
			if n.Contains(ip) {
				out = append(out, ip.String())
				break
			}
		}
	}
	return uniqueSorted(out)
}

func isServiceType(name string) bool {
	return strings.HasPrefix(name, "_") && strings.Contains(name, "._") && strings.HasSuffix(name, ".local")
}

func protocolFromType(serviceType string) string {
	switch {
	case strings.Contains(serviceType, "._udp."):
		return "udp"
	default:
		return "tcp"
	}
}

func labelFromType(serviceType string) string {
	serviceType = normalizeName(serviceType)
	if serviceType == "" {
		return "unknown"
	}
	part := strings.Split(serviceType, ".")[0]
	return strings.TrimPrefix(part, "_")
}

func instanceName(instance, serviceType string) string {
	instance = normalizeName(instance)
	serviceType = normalizeName(serviceType)
	if serviceType != "" && strings.HasSuffix(instance, "."+serviceType) {
		return strings.TrimSuffix(instance, "."+serviceType)
	}
	return instance
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func banner(txt []string) string {
	if len(txt) == 0 {
		return ""
	}
	return strings.Join(txt, ",")
}

func addUnique(slice *[]string, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	for _, existing := range *slice {
		if existing == value {
			return
		}
	}
	*slice = append(*slice, value)
}

func appendUniqueString(slice []string, value string) []string {
	for _, existing := range slice {
		if existing == value {
			return slice
		}
	}
	return append(slice, value)
}

func mergeStrings(a, b []string) []string {
	for _, item := range b {
		a = appendUniqueString(a, item)
	}
	sort.Strings(a)
	return a
}

func uniqueSorted(items []string) []string {
	var out []string
	for _, item := range items {
		out = appendUniqueString(out, item)
	}
	sort.Strings(out)
	return out
}

func maxTTL(a, b uint32) uint32 {
	if b > a {
		return b
	}
	return a
}

func put16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func read16(b []byte) uint16 {
	return uint16(b[0])<<8 | uint16(b[1])
}

func read32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func ip4ToUint(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uintToIP4(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}
