package engine

import "encoding/binary"

const maxMPLSLabels = 32

// MPLSStackEntry is one MPLS label stack entry carried in an ICMP extension
// object (RFC 4950).
type MPLSStackEntry struct {
	Label uint32 // 20-bit label
	TC    uint8  // 3-bit traffic class (formerly EXP)
	S     bool   // bottom-of-stack bit
	TTL   uint8  // 8-bit MPLS TTL
}

// ExtractMPLS returns the MPLS label stacks found in the ICMP extension
// structure of a raw ICMPv4 or ICMPv6 Time Exceeded / Destination Unreachable
// message. raw starts at the ICMP header. It returns nil when no valid
// extension structure or MPLS Label Stack Object (Class-Num 1, C-Type 1) is
// present. Both RFC 4884 length attributes and the legacy fixed 128-octet
// original-datagram layout are accepted.
func ExtractMPLS(raw []byte, fam Family) []MPLSStackEntry {
	if len(raw) < 8 {
		return nil
	}
	var extOff int
	switch fam {
	case FamilyV4:
		length := int(raw[5]) // RFC 4884 Length in 32-bit words
		if length == 0 {
			extOff = 8 + 128 // legacy fixed 128-octet original datagram
			if len(raw) < extOff+8 {
				return nil
			}
		} else {
			extOff = 8 + length*4
		}
	case FamilyV6:
		length := int(raw[4]) // RFC 4884 Length in 64-bit words
		if length == 0 {
			extOff = 8 + 128
			if len(raw) < extOff+8 {
				return nil
			}
		} else {
			extOff = 8 + length*8
		}
	default:
		return nil
	}
	if extOff < 8 || extOff+4 > len(raw) {
		return nil
	}
	return parseMPLSExtension(raw[extOff:])
}

func parseMPLSExtension(ext []byte) []MPLSStackEntry {
	if len(ext) < 4 {
		return nil
	}
	// Extension header: 4-bit version (must be 2), 12 reserved bits, checksum.
	// RFC 4884 requires senders to zero the reserved bits but does not require
	// receivers to drop nonzero reserved bits; ignore them for compatibility
	// with non-compliant routers while still validating version and checksum.
	if ext[0]>>4 != 2 {
		return nil
	}
	type object struct {
		classNum byte
		cType    byte
		payload  []byte
	}
	var objects []object
	off := 4
	for off+4 <= len(ext) {
		objLen := int(binary.BigEndian.Uint16(ext[off : off+2]))
		if objLen < 4 || objLen%4 != 0 || off+objLen > len(ext) {
			break // malformed object or trailing padding: stop extension boundary here
		}
		objects = append(objects, object{
			classNum: ext[off+2],
			cType:    ext[off+3],
			payload:  ext[off+4 : off+objLen],
		})
		off += objLen
	}
	if len(objects) == 0 {
		return nil
	}
	// RFC 4884 checksum covers the extension header and its objects, not any
	// trailing padding bytes that may follow the extension structure.
	if !extensionChecksumValid(ext[:off]) {
		return nil
	}

	var labels []MPLSStackEntry
	for _, obj := range objects {
		if obj.classNum != 1 || obj.cType != 1 { // MPLS Label Stack Object
			continue
		}
		payload := obj.payload
		if len(payload) == 0 || len(payload)%4 != 0 {
			return nil
		}
		for i := 0; i+4 <= len(payload); i += 4 {
			v := binary.BigEndian.Uint32(payload[i : i+4])
			entry := MPLSStackEntry{
				Label: v >> 12,
				TC:    uint8((v >> 9) & 0x7),
				S:     (v>>8)&0x1 != 0,
				TTL:   uint8(v),
			}
			labels = append(labels, entry)
			if entry.S || len(labels) >= maxMPLSLabels {
				return labels
			}
		}
		// RFC 4950 defines a single MPLS Label Stack Object per message;
		// ignore any additional MPLS objects after the first valid one.
		return labels
	}
	return nil
}

func extensionChecksumValid(ext []byte) bool {
	stored := binary.BigEndian.Uint16(ext[2:4])
	if stored == 0 {
		return true // RFC 4884: zero means no checksum was transmitted
	}
	var sum uint32
	for i := 0; i+1 < len(ext); i += 2 {
		if i == 2 { // checksum field treated as zero while computing
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(ext[i : i+2]))
		if sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
	}
	if len(ext)%2 != 0 {
		sum += uint32(ext[len(ext)-1]) << 8
		if sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
	}
	return ^uint16(sum) == stored
}

func cloneMPLS(entries []MPLSStackEntry) []MPLSStackEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]MPLSStackEntry, len(entries))
	copy(out, entries)
	return out
}
