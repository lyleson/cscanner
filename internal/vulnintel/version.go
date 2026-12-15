package vulnintel

import (
	"strconv"
	"strings"
	"unicode"
)

// Vendor comparison. Each vendor's package manager orders versions differently,
// and getting that wrong turns a fixed endpoint into a false positive (or an
// unfixed one into a false negative), so the comparators follow the vendor
// rules instead of a numeric parse.

// CompareDebian compares two Debian package versions (epoch:upstream-revision)
// with the dpkg ordering used by Debian and Ubuntu.
func CompareDebian(a, b string) int {
	ea, ua, ra := splitDebian(a)
	eb, ub, rb := splitDebian(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := debianPart(ua, ub); c != 0 {
		return c
	}
	return debianPart(ra, rb)
}

func splitDebian(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil && n >= 0 {
			epoch = n
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// debianPart implements dpkg's verrevcmp: non-digit blocks are compared with
// '~' sorting before everything, letters before non-letters, and digit blocks
// numerically.
func debianPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		// Compare non-digit prefix.
		for (len(a) > 0 && !isDigit(a[0])) || (len(b) > 0 && !isDigit(b[0])) {
			ca, cb := debianOrder(a), debianOrder(b)
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
			if len(a) > 0 && !isDigit(a[0]) {
				a = a[1:]
			}
			if len(b) > 0 && !isDigit(b[0]) {
				b = b[1:]
			}
		}
		// Compare digit prefix numerically, without integer overflow.
		a = strings.TrimLeft(a, "0")
		b = strings.TrimLeft(b, "0")
		na, nb := 0, 0
		for na < len(a) && isDigit(a[na]) {
			na++
		}
		for nb < len(b) && isDigit(b[nb]) {
			nb++
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
		if a[:na] != b[:nb] {
			if a[:na] < b[:nb] {
				return -1
			}
			return 1
		}
		a, b = a[na:], b[nb:]
	}
	return 0
}

func debianOrder(v string) int {
	if v == "" {
		return 0 // end of string sorts before any character, including '~'
	}
	c := v[0]
	switch {
	case c == '~':
		return -1
	case unicode.IsLetter(rune(c)):
		return int(c)
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// CompareRPM compares two RPM package versions (epoch:version-release) with
// rpmvercmp ordering used by Red Hat, Fedora, CentOS, Rocky and AlmaLinux.
func CompareRPM(a, b string) int {
	ea, va, ra := splitRPM(a)
	eb, vb, rb := splitRPM(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := rpmPart(va, vb); c != 0 {
		return c
	}
	return rpmPart(ra, rb)
}

func splitRPM(v string) (epoch int, version, release string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil && n >= 0 {
			epoch = n
			v = v[i+1:]
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// rpmPart follows rpmvercmp: non-alphanumeric separators are skipped (except
// '~' and '^'), numeric segments compare numerically, alpha segments
// lexically, and a numeric segment beats an alpha segment.
func rpmPart(a, b string) int {
	for {
		a = strings.TrimLeft(a, " \t\n\r\f\v.-_+")
		b = strings.TrimLeft(b, " \t\n\r\f\v.-_+")
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
			if ta && !tb {
				return -1
			}
			if !ta && tb {
				return 1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if strings.HasPrefix(a, "^") || strings.HasPrefix(b, "^") {
			ta, tb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
			if ta && !tb {
				if b == "" {
					return 1
				}
				return -1
			}
			if !ta && tb {
				if a == "" {
					return -1
				}
				return 1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			if a == b {
				return 0
			}
			if a == "" {
				return -1
			}
			return 1
		}
		na, nb := firstSegment(a), firstSegment(b)
		sa, sb := a[:na], b[:nb]
		numericA, numericB := isDigit(sa[0]), isDigit(sb[0])
		if numericA != numericB {
			if numericA {
				return 1
			}
			return -1
		}
		if numericA {
			ta, tb := strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(ta) != len(tb) {
				if len(ta) < len(tb) {
					return -1
				}
				return 1
			}
			if ta != tb {
				if ta < tb {
					return -1
				}
				return 1
			}
		} else if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
		a, b = a[na:], b[nb:]
	}
}

func firstSegment(s string) int {
	i := 0
	if isDigit(s[0]) {
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		return i
	}
	for i < len(s) && (unicode.IsLetter(rune(s[i])) || s[i] == '~' || s[i] == '^') {
		i++
	}
	if i == 0 {
		return 1
	}
	return i
}

// CompareDotted compares dotted numeric versions such as Windows builds or
// application version strings. Missing components are zero; a non-numeric
// suffix is ignored after the numeric prefix of each component.
func CompareDotted(a, b string) int {
	pa := strings.FieldsFunc(strings.TrimSpace(a), func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	pb := strings.FieldsFunc(strings.TrimSpace(b), func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, nb := 0, 0
		if i < len(pa) {
			na = leadingInt(pa[i])
		}
		if i < len(pb) {
			nb = leadingInt(pb[i])
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func leadingInt(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	n, _ := strconv.Atoi(s[:i])
	return n
}

// CompareVersion selects the comparator for a vendor.
func CompareVersion(vendor, a, b string) int {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "debian", "ubuntu":
		return CompareDebian(a, b)
	case "redhat", "rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "suse", "opensuse":
		return CompareRPM(a, b)
	default:
		return CompareDotted(a, b)
	}
}
