package com.tracenet.service.threatintel;

import com.tracenet.domain.threatintel.IpScope;
import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;

/**
 * Classifies IPv4 and IPv6 addresses so non-public, internal, loopback, link-local,
 * multicast, and RFC documentation/reserved addresses are never transmitted externally.
 */
@Component
public class IpScopeClassifier {

    public IpScope classify(String normalizedIp) {
        if (normalizedIp == null || normalizedIp.isBlank()) {
            return IpScope.NOT_APPLICABLE;
        }
        String candidate = normalizedIp.trim();
        if (candidate.startsWith("[") && candidate.endsWith("]")) {
            candidate = candidate.substring(1, candidate.length() - 1);
        }
        try {
            InetAddress addr = InetAddress.getByName(candidate);
            if (addr.isLoopbackAddress()) {
                return IpScope.LOOPBACK;
            }
            if (addr.isLinkLocalAddress()) {
                return IpScope.LINK_LOCAL;
            }
            if (addr.isSiteLocalAddress()) {
                return IpScope.PRIVATE;
            }
            if (addr.isAnyLocalAddress() || addr.isMulticastAddress()) {
                return IpScope.RESERVED;
            }
            byte[] bytes = addr.getAddress();
            if (addr instanceof Inet4Address && bytes.length == 4) {
                return classifyIpv4Bytes(bytes);
            }
            if (addr instanceof Inet6Address && bytes.length == 16) {
                return classifyIpv6Bytes(bytes);
            }
            return IpScope.RESERVED;
        } catch (Exception ex) {
            return IpScope.RESERVED;
        }
    }

    public boolean isPublicRoutableIp(String normalizedIp) {
        return classify(normalizedIp) == IpScope.PUBLIC;
    }

    public boolean isReservedLocalDomain(String normalizedDomain) {
        if (normalizedDomain == null || normalizedDomain.isBlank()) {
            return true;
        }
        String lower = normalizedDomain.toLowerCase(Locale.ROOT);
        return lower.equals("localhost")
                || lower.endsWith(".local")
                || lower.endsWith(".internal")
                || lower.endsWith(".home.arpa")
                || lower.endsWith(".invalid")
                || lower.endsWith(".test")
                || lower.endsWith(".example")
                || lower.equals("example.com")
                || lower.equals("example.net")
                || lower.equals("example.org")
                || lower.endsWith(".example.com")
                || lower.endsWith(".example.net")
                || lower.endsWith(".example.org");
    }

    private IpScope classifyIpv4Bytes(byte[] b) {
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b[2] & 0xFF;

        if (b0 == 0) return IpScope.RESERVED;                          // 0.0.0.0/8
        if (b0 == 10) return IpScope.PRIVATE;                          // 10.0.0.0/8
        if (b0 == 100 && b1 >= 64 && b1 <= 127) return IpScope.PRIVATE;// 100.64.0.0/10 CGNAT
        if (b0 == 127) return IpScope.LOOPBACK;                        // 127.0.0.0/8
        if (b0 == 169 && b1 == 254) return IpScope.LINK_LOCAL;         // 169.254.0.0/16
        if (b0 == 172 && b1 >= 16 && b1 <= 31) return IpScope.PRIVATE; // 172.16.0.0/12
        if (b0 == 192 && b1 == 0 && b2 == 0) return IpScope.RESERVED;  // 192.0.0.0/24
        if (b0 == 192 && b1 == 0 && b2 == 2) return IpScope.RESERVED;  // TEST-NET-1
        if (b0 == 192 && b1 == 168) return IpScope.PRIVATE;            // 192.168.0.0/16
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return IpScope.RESERVED; // Benchmarking
        if (b0 == 198 && b1 == 51 && b2 == 100) return IpScope.RESERVED;  // TEST-NET-2
        if (b0 == 203 && b1 == 0 && b2 == 113) return IpScope.RESERVED;   // TEST-NET-3
        if (b0 >= 224) return IpScope.RESERVED;                        // Multicast + Reserved
        return IpScope.PUBLIC;
    }

    private IpScope classifyIpv6Bytes(byte[] b) {
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b[2] & 0xFF;
        int b3 = b[3] & 0xFF;

        // Unique Local Addresses fc00::/7
        if ((b0 & 0xFE) == 0xFC) {
            return IpScope.PRIVATE;
        }
        // Documentation range 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
            return IpScope.RESERVED;
        }
        // IPv4-mapped IPv6 ::ffff:a.b.c.d
        boolean ipv4Mapped = true;
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) {
                ipv4Mapped = false;
                break;
            }
        }
        if (ipv4Mapped && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF) {
            return classifyIpv4Bytes(new byte[]{b[12], b[13], b[14], b[15]});
        }
        return IpScope.PUBLIC;
    }
}
