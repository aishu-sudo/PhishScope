//
//  DNSFilterTunnelProvider.swift
//  PhishScope-iOS-DNS-Shim
//
//  Architecture: Apple NetworkExtension (NEDNSProxyProvider / NEPacketTunnelProvider)
//  Purpose: Intercept all outbound DNS queries across WhatsApp, SMS, Safari, Chrome, Telegram on iPhone,
//           inspect against PhishScope AI heuristics, and block phishing domains instantly.
//

import Foundation
import NetworkExtension
import UserNotifications

class DNSFilterTunnelProvider: NEPacketTunnelProvider {

    // PhishScope Known Allowlist
    private let allowlist: Set<String> = [
        "google.com", "apple.com", "facebook.com", "instagram.com", "whatsapp.com",
        "youtube.com", "github.com", "microsoft.com", "cloudflare.com", "vercel.app"
    ]

    // PhishScope High-Risk TLDs & Keywords
    private let highRiskTLDs: Set<String> = [
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "club", "site"
    ]
    private let lureKeywords = [
        "login", "verify", "secure", "account", "bank", "update", "signin",
        "password", "wallet", "crypto", "alert", "billing"
    ]

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // 1. Configure Local Loopback Network Tunnel
        let tunnelNetworkSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // 2. Intercept Outbound IPv4 DNS (Port 53)
        let dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dnsSettings.matchDomains = [""] // Intercept all domains globally
        tunnelNetworkSettings.dnsSettings = dnsSettings

        // Assign Loopback IP Settings
        let ipv4Settings = NEIPv4Settings(addresses: ["10.8.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4Settings.includedRoutes = [NEIPv4Route(destinationAddress: "10.8.0.0", subnetMask: "255.255.0.0")]
        tunnelNetworkSettings.ipv4Settings = ipv4Settings

        setTunnelNetworkSettings(tunnelNetworkSettings) { error in
            if let error = error {
                completionHandler(error)
                return
            }
            // Begin reading system DNS packets from packet flow
            self.readPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] (packets, protocols) in
            guard let self = self else { return }

            for packet in packets {
                self.processDNSPacket(packet)
            }

            // Continuous asynchronous packet listening
            self.readPackets()
        }
    }

    private func processDNSPacket(_ packet: Data) {
        // Parse raw UDP / DNS Packet to extract requested hostname
        guard let queriedDomain = extractDomainFromDNSPacket(packet) else { return }

        // Evaluate domain against PhishScope Heuristics & Intelligence
        let isPhishing = inspectDomain(queriedDomain)

        if isPhishing {
            // Block query: Trigger iOS Push Notification & drop DNS resolution (NXDOMAIN)
            sendThreatBlockedNotification(domain: queriedDomain)
            // Dropping packet prevents iPhone from loading the malicious site!
        } else {
            // Forward clean packet to upstream DNS (Cloudflare 1.1.1.1 / Google 8.8.8.8)
            packetFlow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)])
        }
    }

    private func inspectDomain(_ domain: String) -> Bool {
        let clean = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)

        // Allowlist bypass
        for allowed in allowlist {
            if clean == allowed || clean.hasSuffix("." + allowed) {
                return false
            }
        }

        // TLD Check
        let parts = clean.split(separator: ".")
        if let tld = parts.last, highRiskTLDs.contains(String(tld)) {
            // If high risk TLD contains phishing lure words -> 100% Phishing
            for kw in lureKeywords {
                if clean.contains(kw) {
                    return true
                }
            }
        }

        // Brand Impersonation Check (e.g. "paypal-security-update")
        if clean.contains("paypal") || clean.contains("facebook") || clean.contains("binance") {
            let base = parts.suffix(2).joined(separator: ".")
            if !base.contains("paypal.com") && !base.contains("facebook.com") {
                return true
            }
        }

        return false
    }

    private func extractDomainFromDNSPacket(_ data: Data) -> String? {
        // Simple RFC 1035 DNS Question parser for demonstration
        guard data.count > 12 else { return nil }
        var position = 12
        var domainParts: [String] = []

        while position < data.count {
            let length = Int(data[position])
            if length == 0 { break }
            position += 1
            if position + length > data.count { break }
            let subData = data.subdata(in: position..<(position + length))
            if let part = String(data: subData, encoding: .ascii) {
                domainParts.append(part)
            }
            position += length
        }

        let fullDomain = domainParts.joined(separator: ".")
        return fullDomain.isEmpty ? nil : fullDomain
    }

    private func sendThreatBlockedNotification(domain: String) {
        let content = UNMutableNotificationContent()
        content.title = "🛡️ PhishScope: Phishing Threat Blocked"
        content.body = "Intercepted malicious link [\(domain)] before your iPhone opened it."
        content.sound = .defaultCritical

        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
