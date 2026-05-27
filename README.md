# mdnsmap

`mdnsmap` is a small Golang CLI for discovering mDNS-advertised assets and filtering them by IPv4 target range and service port range.

It sends multicast DNS questions to `224.0.0.251:5353`, parses PTR/SRV/TXT/A/AAAA records, and prints service assets with `ip`, `port`, `host`, TTL, and deep TXT banner fields such as QNAP `qdiscover` metadata.

## Build

```powershell
go build -o mdnsmap.exe .
```

## Usage

```powershell
.\mdnsmap.exe -targets 192.168.1.0/24 -ports 1-65535 -timeout 8s
```

Useful flags:

- `-targets`: comma-separated IPv4 CIDRs, hosts, or ranges. Examples: `192.168.1.0/24`, `192.168.1.10`, `192.168.1.10-192.168.1.30`
- `-ports`: comma-separated ports or ranges. Examples: `80,443,5000-5010`
- `-timeout`: total discovery duration
- `-format`: `text` or `json`
- `-include-empty`: exit successfully even if no matching assets are discovered
- `-v`: diagnostic logs

## Example

```text
services:
9/tcp workstation:
Name=slw-nas [24:5e:be:69:a3:13]
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
5000/tcp qdiscover:
Name=slw-nas
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
answers:
PTR:
_qdiscover._tcp.local
_workstation._tcp.local
```

## Notes

mDNS is link-local multicast. The target range is used as an output filter over addresses returned by mDNS responders; it is not a TCP connect scan.
