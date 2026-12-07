package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

func dnsProbe(ctx context.Context, resolver, domain string) (int64, string, error) {
	if !validDomain(domain) {
		return 0, "", problem("DNS domain must be a valid ASCII domain (use punycode for international names)")
	}
	host, port, err := net.SplitHostPort(resolver)
	if err != nil {
		host, port = strings.Trim(resolver, "[]"), "53"
	}
	portNumber, err := strconv.Atoi(port)
	if net.ParseIP(host) == nil || err != nil || portNumber < 1 || portNumber > 65535 {
		return 0, "", problem("DNS resolver must be an IP address with an optional port")
	}
	query := make([]byte, 12, 280)
	if _, err := rand.Read(query[:2]); err != nil {
		return 0, "", err
	}
	query[2], query[5] = 1, 1 // Recursion desired, one A/IN question, no EDNS.
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 1, 0, 1)
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopCancel()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	n, err := conn.Write(query)
	transferred := int64(n)
	if err != nil {
		return transferred, "", err
	}
	packet := make([]byte, 513)
	n, err = conn.Read(packet)
	transferred += int64(n)
	if err != nil {
		return transferred, "", err
	}
	if n > 512 {
		return transferred, "", problem("DNS response exceeded the 512-byte limit for this non-EDNS query")
	}
	packet = packet[:n]
	rcode, err := validateDNS(packet, binary.BigEndian.Uint16(query[:2]), domain)
	if err != nil {
		return transferred, "", err
	}
	message := "DNS reply matched the fresh query ID and question; this is resolver reachability, not tunnel health"
	if rcode == 3 {
		message = "DNS NXDOMAIN reply matched the fresh query ID and question; this is resolver reachability, not tunnel health"
	}
	return transferred, message, nil
}

func validateDNS(packet []byte, id uint16, domain string) (int, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[:2]) != id {
		return 0, problem("DNS reply has a mismatched transaction ID or short header")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 || binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return 0, problem("DNS reply has invalid QR/opcode/question count or was truncated")
	}
	rcode := int(flags & 15)
	if rcode != 0 && rcode != 3 {
		return 0, problem(fmt.Sprintf("DNS resolver returned error code %d", rcode))
	}
	question, offset, err := dnsName(packet, 12)
	if err != nil || !strings.EqualFold(question, strings.TrimSuffix(domain, ".")) || offset+4 > len(packet) || binary.BigEndian.Uint16(packet[offset:]) != 1 || binary.BigEndian.Uint16(packet[offset+2:]) != 1 {
		return 0, problem("DNS reply question does not match the requested A/IN domain")
	}
	offset += 4
	count := int(binary.BigEndian.Uint16(packet[6:8])) + int(binary.BigEndian.Uint16(packet[8:10])) + int(binary.BigEndian.Uint16(packet[10:12]))
	if count > 64 {
		return 0, problem("DNS reply contains too many records")
	}
	for i := 0; i < count; i++ {
		_, offset, err = dnsName(packet, offset)
		if err != nil || offset+10 > len(packet) {
			return 0, problem("DNS reply contains a malformed record")
		}
		rdataLength := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
		offset += 10
		if offset+rdataLength > len(packet) {
			return 0, problem("DNS reply contains truncated record data")
		}
		offset += rdataLength
	}
	if offset != len(packet) {
		return 0, problem("DNS reply contains unexpected trailing data")
	}
	return rcode, nil
}

// dnsName supports compression, but bounds pointer traversal and expanded name
// length so cyclic or adversarial packets cannot loop or allocate excessively.
func dnsName(packet []byte, start int) (string, int, error) {
	offset, end, jumps := start, -1, 0
	labels := make([]string, 0, 4)
	expanded := 0
	for {
		if offset < 0 || offset >= len(packet) || jumps > 16 {
			return "", 0, problem("DNS name is truncated or has cyclic compression")
		}
		length := int(packet[offset])
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(packet) {
				return "", 0, problem("DNS name has a truncated pointer")
			}
			if end < 0 {
				end = offset + 2
			}
			offset = (length&63)<<8 | int(packet[offset+1])
			jumps++
			continue
		}
		offset++
		if length == 0 {
			if end < 0 {
				end = offset
			}
			return strings.Join(labels, "."), end, nil
		}
		if length > 63 || offset+length > len(packet) {
			return "", 0, problem("DNS name label is malformed")
		}
		expanded += length + 1
		if expanded > 254 {
			return "", 0, problem("DNS name is too long")
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}
}
