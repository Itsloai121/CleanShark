--[[
  Clean View for Wireshark
  ------------------------
  Adds a "Clean View" section to every packet's details pane that explains
  the packet in plain, organized language:

    Clean View: <one-line summary of what happened>
      What happened ........ plain-English sentence
      Overview ............. number, time, size, protocol, direction
      Who is talking ....... source / destination (IP, port, service, MAC)
      Connection ........... TCP flags explained, data size, sequence numbers
      Details .............. DNS / HTTP / TLS / ARP / ICMP / DHCP specifics
      Problems ............. retransmissions, resets, errors (if any)

  Filterable fields (also usable as columns):
    cleanview.what, cleanview.from, cleanview.to, cleanview.service,
    cleanview.problem

  Works on its own in any Wireshark 4.x with Lua (put it in the personal Lua
  plugin folder) and feeds the Clean View card in CleanShark.

  SPDX-License-Identifier: GPL-2.0-or-later
]]

local cv = Proto("cleanview", "Clean View")

local f_what    = ProtoField.string("cleanview.what",    "What happened")
local f_from    = ProtoField.string("cleanview.from",    "From")
local f_to      = ProtoField.string("cleanview.to",      "To")
local f_service = ProtoField.string("cleanview.service", "Service")
local f_problem = ProtoField.string("cleanview.problem", "Problem")
local f_card    = ProtoField.string("cleanview.card",    "Card (JSON for Clean Viewer)")
local f_srcname = ProtoField.string("cleanview.src_name", "From (name)")
local f_dstname = ProtoField.string("cleanview.dst_name", "To (name)")
local f_kind    = ProtoField.string("cleanview.kind",     "Type")
local f_alert   = ProtoField.string("cleanview.alert",    "Security alert")
local f_noise   = ProtoField.bool("cleanview.noise",      "Background noise")
cv.fields = { f_what, f_from, f_to, f_service, f_problem, f_card,
              f_srcname, f_dstname, f_kind, f_alert, f_noise }

---------------------------------------------------------------------------
-- State shared across packets (reset whenever a new capture is loaded)
---------------------------------------------------------------------------
local learned = {}   -- ip -> host name (from DNS answers, TLS SNI, HTTP Host)
local scans = {}     -- "src>dst" -> { port = true, n = count }
local sweeps = {}    -- "src:port" -> { host = true, n = count }
local arpmacs = {}   -- ip -> { mac = true, n = count }
local ME = nil       -- { ips = {}, gw = {}, dns = {} } from CLEANVIEW_ME (set by the Clean View build)

local function load_me()
    ME = { ips = {}, gw = {}, dns = {} }
    local raw = os.getenv("CLEANVIEW_ME") or ""
    for key, list in raw:gmatch("(%a+)=([^;]*)") do
        if ME[key] then
            for ip in list:gmatch("[^,]+") do ME[key][ip:lower()] = true end
        end
    end
end

function cv.init()
    learned, scans, sweeps, arpmacs = {}, {}, {}, {}
    load_me()
end

local KNOWN_NAMES = {
    ["1.1.1.1"] = "Cloudflare DNS", ["1.0.0.1"] = "Cloudflare DNS",
    ["8.8.8.8"] = "Google DNS", ["8.8.4.4"] = "Google DNS", ["9.9.9.9"] = "Quad9 DNS",
    ["208.67.222.222"] = "OpenDNS", ["208.67.220.220"] = "OpenDNS",
    ["224.0.0.251"] = "local devices (mDNS)", ["ff02::fb"] = "local devices (mDNS)",
    ["239.255.255.250"] = "local devices (SSDP)", ["ff02::c"] = "local devices (SSDP)",
    ["224.0.0.252"] = "local devices (LLMNR)", ["ff02::1:3"] = "local devices (LLMNR)",
    ["224.0.0.22"] = "local routers", ["ff02::16"] = "local routers", ["224.0.0.18"] = "local routers",
    ["ff02::1"] = "all local devices", ["ff02::2"] = "local routers",
    ["255.255.255.255"] = "everyone on the network",
}

-- returns name, role  (role: me | router | dns | site | known | group)
local function name_of(ip)
    if not ip or ip == "?" then return nil end
    ip = tostring(ip)
    local l = ip:lower()
    if not ME then load_me() end
    if ME.ips[l] or l == "127.0.0.1" or l == "::1" then return "Your PC", "me" end
    if ME.gw[l] then return "Your router", "router" end
    if learned[ip] then return learned[ip], "site" end
    if ME.dns[l] then
        local provider = KNOWN_NAMES[ip] and KNOWN_NAMES[ip]:gsub(" DNS$", "") or nil
        return provider and ("Your DNS server (" .. provider .. ")") or "Your DNS server", "dns"
    end
    if KNOWN_NAMES[l] then return KNOWN_NAMES[l], "known" end
    if ip:match("^%d+%.%d+%.%d+%.255$") then return "everyone on the network", "group" end
    return nil
end

-- replace a whole-word IP inside a sentence with its friendly name
local function swap_ip(text, ip, name, role)
    if not ip or not name then return text end
    local out, pos = {}, 1
    while true do
        local s, e = text:find(ip, pos, true)
        if not s then break end
        local before = s > 1 and text:sub(s - 1, s - 1) or ""
        local after = text:sub(e + 1, e + 1)
        local after2 = text:sub(e + 2, e + 2)
        local ok = not before:match("[%w%.:%-]") and not after:match("[%w%-]")
                   and not (after == "." and after2:match("[%w]"))
        out[#out + 1] = text:sub(pos, s - 1)
        if ok then
            local n = name
            if s > 1 and (role == "me" or role == "router" or role == "dns") then
                n = n:sub(1, 1):lower() .. n:sub(2)
            end
            out[#out + 1] = n
        else
            out[#out + 1] = text:sub(s, e)
        end
        pos = e + 1
    end
    out[#out + 1] = text:sub(pos)
    return table.concat(out)
end

local function setcount(tbl, key, member)
    local t = tbl[key]
    if not t then t = { n = 0 }; tbl[key] = t end
    if not t[member] then t[member] = true; t.n = t.n + 1 end
    return t
end

---------------------------------------------------------------------------
-- Field extractors (created safely: a missing field never breaks the script)
---------------------------------------------------------------------------
local function fld(name)
    local ok, f = pcall(Field.new, name)
    if ok then return f end
    return nil
end

local X = {}
for _, name in ipairs({
    "frame.number", "frame.time", "frame.protocols", "frame.time_relative", "frame.len",
    "eth.src", "eth.dst", "eth.src_resolved", "eth.dst_resolved",
    "ip.src", "ip.dst", "ip.ttl", "ipv6.src", "ipv6.dst", "ipv6.hlim",
    "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.len", "tcp.seq", "tcp.ack",
    "tcp.window_size", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin",
    "tcp.flags.reset", "tcp.flags.push",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.duplicate_ack", "tcp.analysis.zero_window",
    "tcp.analysis.lost_segment", "tcp.analysis.out_of_order",
    "tcp.analysis.ack_rtt",
    "udp.srcport", "udp.dstport", "udp.length", "udp.stream",
    "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dns.qry.type",
    "dns.a", "dns.aaaa", "dns.cname", "dns.ptr.domain_name", "dns.time",
    "http.request.method", "http.request.uri", "http.host", "http.user_agent",
    "http.response.code", "http.response.phrase", "http.content_type",
    "http.server", "http.time",
    "tls.handshake.type", "tls.handshake.extensions_server_name",
    "tls.record.content_type", "tls.handshake.ciphersuite",
    "tls.handshake.extensions.supported_version", "tls.alert_message.desc",
    "quic.long.packet_type", "quic.header_form",
    "tcp.analysis.keep_alive", "tcp.analysis.keep_alive_ack", "tcp.reassembled_in",
    "http.authorization", "urlencoded-form.key", "ftp.request.command",
    "pop.request.command", "imap.request", "smtp.req.command", "telnet",
    "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.src.hw_mac",
    "icmp.type", "icmp.code", "icmpv6.type",
    "dhcp.option.dhcp", "dhcp.option.hostname", "dhcp.ip.your",
    "dhcp.option.requested_ip_address",
}) do
    X[name] = fld(name)
end

-- first value of a field (or nil)
local function v(name)
    local f = X[name]
    if not f then return nil end
    local fi = f()
    if fi == nil then return nil end
    return fi.value
end

-- display text of a field (or nil)
local function d(name)
    local f = X[name]
    if not f then return nil end
    local fi = f()
    if fi == nil then return nil end
    return fi.display
end

-- all values of a field as strings
local function all(name)
    local f = X[name]
    local out = {}
    if not f then return out end
    for _, fi in ipairs({ f() }) do out[#out + 1] = tostring(fi.value) end
    return out
end

local function has(name) return X[name] ~= nil and X[name]() ~= nil end

local function truthy(x) return x == true or x == 1 end

local function contains(list, val)
    for _, x in ipairs(list) do if x == val then return true end end
    return false
end

local function join(list, sep, max)
    max = max or #list
    local t = {}
    for i = 1, math.min(#list, max) do t[#t + 1] = list[i] end
    local s = table.concat(t, sep or ", ")
    if #list > max then s = s .. string.format(" (+%d more)", #list - max) end
    return s
end

local function bytes(n)
    n = tonumber(n) or 0
    if n >= 1048576 then return string.format("%.1f MB", n / 1048576) end
    if n >= 1024 then return string.format("%.1f KB", n / 1024) end
    return string.format("%d bytes", n)
end

---------------------------------------------------------------------------
-- Lookup tables
---------------------------------------------------------------------------
local SERVICES = {
    [20] = "FTP data", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP (email)",
    [53] = "DNS", [67] = "DHCP", [68] = "DHCP", [69] = "TFTP", [80] = "HTTP (web)",
    [110] = "POP3 (email)", [123] = "NTP (time)", [137] = "NetBIOS name", [138] = "NetBIOS",
    [139] = "NetBIOS/SMB", [143] = "IMAP (email)", [161] = "SNMP", [389] = "LDAP",
    [443] = "HTTPS (secure web)", [445] = "SMB (file sharing)", [465] = "SMTPS (email)",
    [587] = "SMTP (email)", [993] = "IMAPS (email)", [995] = "POP3S (email)",
    [1900] = "SSDP (device discovery)", [3306] = "MySQL", [3389] = "Remote Desktop",
    [5353] = "mDNS (local discovery)", [5355] = "LLMNR (local names)", [5432] = "PostgreSQL",
    [8080] = "HTTP (alt)", [8443] = "HTTPS (alt)",
}

local DNS_TYPES = {
    [1] = "A (IPv4 address)", [2] = "NS (name server)", [5] = "CNAME (alias)",
    [6] = "SOA", [12] = "PTR (reverse lookup)", [15] = "MX (mail server)",
    [16] = "TXT (text)", [28] = "AAAA (IPv6 address)", [33] = "SRV (service)",
    [65] = "HTTPS record", [255] = "ANY",
}

local DNS_RCODES = {
    [0] = "OK", [1] = "Format error", [2] = "Server failure",
    [3] = "Domain does not exist (NXDOMAIN)", [4] = "Not implemented", [5] = "Refused",
}

local TLS_HANDSHAKE = {
    [1] = "Client Hello", [2] = "Server Hello", [4] = "New Session Ticket",
    [8] = "Encrypted Extensions", [11] = "Certificate", [12] = "Server Key Exchange",
    [13] = "Certificate Request", [14] = "Server Hello Done", [15] = "Certificate Verify",
    [16] = "Client Key Exchange", [20] = "Finished",
}

local TLS_VERSIONS = {
    ["772"] = "TLS 1.3", ["771"] = "TLS 1.2", ["770"] = "TLS 1.1", ["769"] = "TLS 1.0",
}

local ICMP_TYPES = {
    [0] = "Ping reply", [3] = "Destination unreachable", [5] = "Redirect",
    [8] = "Ping request", [11] = "Time exceeded (TTL expired)",
}

local ICMP_UNREACH = {
    [0] = "network unreachable", [1] = "host unreachable", [2] = "protocol unreachable",
    [3] = "port unreachable (nothing listening)", [4] = "fragmentation needed",
    [13] = "blocked by firewall/admin",
}

local ICMPV6_TYPES = {
    [1] = "Destination unreachable", [3] = "Time exceeded", [128] = "Ping request",
    [129] = "Ping reply", [133] = "Router solicitation", [134] = "Router advertisement",
    [135] = "Neighbor solicitation (who has this IPv6?)",
    [136] = "Neighbor advertisement (I have this IPv6)",
    [143] = "Multicast listener report",
}

local DHCP_TYPES = {
    [1] = "Discover (looking for a DHCP server)", [2] = "Offer (server offers an IP)",
    [3] = "Request (device asks for the offered IP)", [4] = "Decline",
    [5] = "ACK (server confirms the IP)", [6] = "NAK (server refuses)",
    [7] = "Release (device gives IP back)", [8] = "Inform",
}

local function service_name(port)
    port = tonumber(port)
    if not port then return nil end
    return SERVICES[port]
end

---------------------------------------------------------------------------
-- Address classification
---------------------------------------------------------------------------
local function classify(ip)
    if not ip then return "unknown" end
    ip = tostring(ip)
    if ip:find(":", 1, true) then
        local l = ip:lower()
        if l == "::1" then return "this computer (loopback)" end
        if l:sub(1, 2) == "ff" then return "multicast group" end
        if l:sub(1, 4) == "fe80" then return "local network device" end
        if l:sub(1, 2) == "fc" or l:sub(1, 2) == "fd" then return "local network device" end
        return "internet"
    end
    local a, b, c, dd = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    a, b, dd = tonumber(a), tonumber(b), tonumber(dd)
    if not a then return "unknown" end
    if ip == "255.255.255.255" then return "everyone on the network (broadcast)" end
    if a == 127 then return "this computer (loopback)" end
    if a >= 224 and a <= 239 then return "multicast group" end
    if ip == "0.0.0.0" then return "no address yet" end
    if a == 10 or (a == 192 and b == 168) or (a == 172 and b >= 16 and b <= 31)
        or (a == 169 and b == 254) or (a == 100 and b >= 64 and b <= 127) then
        if dd == 255 then return "local network (broadcast)" end
        return "local network device"
    end
    return "internet"
end

local function direction(src, dst)
    local s, t = classify(src), classify(dst)
    local sl = s:find("local") or s:find("this computer")
    local tl = t:find("local") or t:find("this computer")
    if s == "internet" and tl then return "Incoming from the internet" end
    if sl and t == "internet" then return "Outgoing to the internet" end
    if t:find("broadcast") or t:find("multicast") then return "Sent to many devices (" .. t .. ")" end
    if sl and tl then return "Inside your local network" end
    return s .. " -> " .. t
end

---------------------------------------------------------------------------
-- Tree helpers
---------------------------------------------------------------------------
local function line(tree, tvb, label, value)
    if value == nil or value == "" then return end
    tree:add(tvb:range(0, 0), string.format("%-18s %s", label .. ":", tostring(value)))
end

local function section(tree, tvb, title)
    return tree:add(tvb:range(0, 0), title)
end

---------------------------------------------------------------------------
-- The post-dissector
---------------------------------------------------------------------------
function cv.dissector(tvb, pinfo, tree)
    -- endpoints --------------------------------------------------------
    local src = v("ip.src") or v("ipv6.src") or v("arp.src.proto_ipv4")
    local dst = v("ip.dst") or v("ipv6.dst") or v("arp.dst.proto_ipv4")
    src = src and tostring(src) or nil
    dst = dst and tostring(dst) or nil

    local is_tcp = has("tcp.srcport")
    local is_udp = has("udp.srcport")
    local sport = v("tcp.srcport") or v("udp.srcport")
    local dport = v("tcp.dstport") or v("udp.dstport")

    -- which side is the "well known" service
    local svc = service_name(dport) or service_name(sport)
    local svc_port = service_name(dport) and dport or (service_name(sport) and sport) or nil

    -- top-most meaningful protocol, from the frame's protocol stack
    local SKIP = { data = true, ["data-text-lines"] = true, media = true, ["tcp.segments"] = true,
                   ethertype = true, json = true, xml = true, png = true, ["image-jfif"] = true,
                   ["image-gif"] = true, ["urlencoded-form"] = true }
    local top
    local stack = d("frame.protocols") or ""
    for p in stack:gmatch("[^:]+") do if not SKIP[p] then top = p end end
    top = (top or "unknown"):upper()

    local problems = {}
    local details = {}   -- { {label, value}, ... }
    local what

    -- extra data for the Clean Viewer app
    local names = {}      -- { {ip, hostname}, ... } learned from DNS / TLS / HTTP
    local alerts = {}     -- security alerts for this packet
    local noise = false   -- background chatter the viewer can hide
    local tcpf = ""       -- S, SA, R, F, A, D (syn, syn-ack, reset, fin, ack, data)
    local arpmac          -- sender MAC of an ARP packet
    local secure_override = false  -- TCP data on a TLS port that Wireshark could not decode
    local function addname(ip, name)
        if ip and name and name ~= "" then
            names[#names + 1] = { tostring(ip), (tostring(name):gsub(":%d+$", "")) }
        end
    end

    local function S(x) return x or "?" end

    -- HTTP -------------------------------------------------------------
    if has("http.request.method") then
        local method = tostring(v("http.request.method"))
        local host = v("http.host") and tostring(v("http.host")) or S(dst)
        local uri = v("http.request.uri") and tostring(v("http.request.uri")) or "/"
        if top == "SSDP" then
            what = method == "NOTIFY"
                and string.format("%s announces itself to the network (device discovery)", S(src))
                or string.format("%s searches the network for devices/services (SSDP %s)", S(src), method)
        else
            what = string.format("%s asks web server %s for %s %s", S(src), host, method, uri)
        end
        details[#details + 1] = { "Request", method .. " " .. uri }
        details[#details + 1] = { "Website", host }
        if v("http.user_agent") then details[#details + 1] = { "Browser/app", tostring(v("http.user_agent")) } end
        if top ~= "SSDP" and v("http.host") then addname(dst, tostring(v("http.host"))) end
        if has("http.authorization") then
            alerts[#alerts + 1] = "Login details sent without encryption (HTTP authorization header)"
        end
        for _, k in ipairs(all("urlencoded-form.key")) do
            local lk = k:lower()
            if lk:find("pass") or lk:find("pwd") or lk == "pin" then
                alerts[#alerts + 1] = "A form containing a password was sent without encryption"
                break
            end
        end
    elseif has("http.response.code") then
        local code = tonumber(tostring(v("http.response.code")))
        local phrase = v("http.response.phrase") and tostring(v("http.response.phrase")) or ""
        what = string.format("Web server %s replies: %d %s", S(src), code or 0, phrase)
        details[#details + 1] = { "Status", string.format("%d %s", code or 0, phrase) }
        if v("http.content_type") then details[#details + 1] = { "Content type", tostring(v("http.content_type")) } end
        if v("http.server") then details[#details + 1] = { "Server software", tostring(v("http.server")) } end
        if v("http.time") then details[#details + 1] = { "Response time", string.format("%.3f s", tonumber(tostring(v("http.time"))) or 0) } end
        if code and code >= 400 then problems[#problems + 1] = "Web error " .. code .. " " .. phrase end
    end

    -- TLS (HTTPS) ------------------------------------------------------
    if not what and (has("tls.handshake.type") or has("tls.record.content_type")) then
        local hs = all("tls.handshake.type")
        local sni = v("tls.handshake.extensions_server_name")
        local hsnames = {}
        for _, h in ipairs(hs) do hsnames[#hsnames + 1] = TLS_HANDSHAKE[tonumber(h)] or ("type " .. h) end
        if #hsnames > 0 then details[#details + 1] = { "Handshake step", join(hsnames, " + ") } end
        if sni then details[#details + 1] = { "Website (SNI)", tostring(sni) } end
        if sni and contains(hs, "1") then addname(dst, sni) end

        if contains(hs, "1") then
            what = string.format("%s starts a secure (encrypted) connection to %s",
                S(src), sni and tostring(sni) or S(dst))
        elseif contains(hs, "2") then
            local ver = v("tls.handshake.extensions.supported_version")
            local vname = ver and TLS_VERSIONS[tostring(ver)] or nil
            what = string.format("Server %s agrees to the secure connection%s",
                S(src), vname and (" using " .. vname) or "")
            if vname then details[#details + 1] = { "TLS version", vname } end
            if d("tls.handshake.ciphersuite") then details[#details + 1] = { "Encryption", d("tls.handshake.ciphersuite") } end
        elseif #hsnames > 0 then
            what = "Secure connection setup: " .. join(hsnames, " + ")
        else
            local ct = all("tls.record.content_type")
            if contains(ct, "21") then
                what = "TLS alert (warning or closing the secure connection)"
                if d("tls.alert_message.desc") then details[#details + 1] = { "Alert", d("tls.alert_message.desc") } end
            else
                what = string.format("Encrypted data from %s to %s (%s) - contents are hidden by encryption",
                    S(src), S(dst), bytes(v("tcp.len")))
            end
        end
    end

    -- QUIC (HTTP/3) ----------------------------------------------------
    if not what and top:upper():find("QUIC") then
        local sni = v("tls.handshake.extensions_server_name")
        if sni then
            what = string.format("%s starts an encrypted QUIC (HTTP/3) connection to %s", S(src), tostring(sni))
            addname(dst, sni)
            details[#details + 1] = { "Website (SNI)", tostring(sni) }
        else
            what = string.format("Encrypted QUIC (HTTP/3) traffic %s -> %s (%s)", S(src), S(dst), bytes(v("udp.length")))
        end
        svc = "QUIC / HTTP/3 (secure web)"
    end

    -- DNS / mDNS / LLMNR -----------------------------------------------
    if not what and has("dns.qry.name") then
        local name = tostring(v("dns.qry.name"))
        local qt = tonumber(tostring(v("dns.qry.type") or ""))
        local qtname = DNS_TYPES[qt] or (qt and ("type " .. qt)) or "?"
        details[#details + 1] = { "Domain", name }
        details[#details + 1] = { "Looking for", qtname }
        if top == "DNS" then
            local longest = 0
            for label in name:gmatch("[^.]+") do longest = math.max(longest, #label) end
            if longest >= 50 or #name >= 120 then
                alerts[#alerts + 1] = "Unusually long domain name - can be a sign of data being smuggled out through DNS (DNS tunnelling)"
            end
        end
        if truthy(v("dns.flags.response")) then
            local rcode = tonumber(tostring(v("dns.flags.rcode") or "0")) or 0
            local answers = {}
            for _, a in ipairs(all("dns.a")) do answers[#answers + 1] = a end
            for _, a in ipairs(all("dns.aaaa")) do answers[#answers + 1] = a end
            local cn = all("dns.cname")
            local ptr = all("dns.ptr.domain_name")
            details[#details + 1] = { "Result", DNS_RCODES[rcode] or ("code " .. rcode) }
            if #cn > 0 then details[#details + 1] = { "Alias of", join(cn, ", ", 5) } end
            if #answers > 0 then details[#details + 1] = { "IP addresses", join(answers, ", ", 8) } end
            if top == "DNS" then for _, a in ipairs(answers) do addname(a, name) end end
            if #ptr > 0 then details[#details + 1] = { "Name", join(ptr, ", ", 5) } end
            if v("dns.time") then details[#details + 1] = { "Answered in", string.format("%.3f s", tonumber(tostring(v("dns.time"))) or 0) } end
            if rcode ~= 0 then
                what = string.format("DNS answer: %s -> %s", name, DNS_RCODES[rcode] or ("error " .. rcode))
                problems[#problems + 1] = "DNS lookup failed: " .. (DNS_RCODES[rcode] or ("code " .. rcode))
            elseif #answers > 0 then
                what = string.format("DNS answer: %s is at %s", name, join(answers, ", ", 3))
            elseif #ptr > 0 then
                what = string.format("DNS answer: %s is named %s", name, join(ptr, ", ", 2))
            else
                what = string.format("DNS answer for %s (%s)", name, qtname)
            end
        else
            what = string.format("%s asks %s: what is the address of %s?", S(src), S(dst), name)
        end
    end

    -- DHCP -------------------------------------------------------------
    if not what and has("dhcp.option.dhcp") then
        local t = tonumber(tostring(v("dhcp.option.dhcp")))
        local tname = DHCP_TYPES[t] or ("type " .. tostring(t))
        what = "DHCP " .. tname
        details[#details + 1] = { "Message", tname }
        if v("dhcp.ip.your") and tostring(v("dhcp.ip.your")) ~= "0.0.0.0" then details[#details + 1] = { "IP given", tostring(v("dhcp.ip.your")) } end
        if v("dhcp.option.requested_ip_address") then details[#details + 1] = { "IP requested", tostring(v("dhcp.option.requested_ip_address")) } end
        if v("dhcp.option.hostname") then details[#details + 1] = { "Device name", tostring(v("dhcp.option.hostname")) } end
    end

    -- ARP --------------------------------------------------------------
    if not what and has("arp.opcode") then
        local op = tonumber(tostring(v("arp.opcode")))
        local mac = v("arp.src.hw_mac") and tostring(v("arp.src.hw_mac")) or "?"
        arpmac = mac
        if op == 1 then
            if src == dst then
                what = string.format("%s announces its own address (gratuitous ARP)", S(src))
            else
                what = string.format("%s asks the local network: who has %s?", S(src), S(dst))
            end
        elseif op == 2 then
            what = string.format("%s answers: I am at hardware address %s", S(src), mac)
        else
            what = "ARP message (opcode " .. tostring(op) .. ")"
        end
        details[#details + 1] = { "Sender MAC", mac }
    end

    -- ICMP -------------------------------------------------------------
    if not what and has("icmp.type") then
        local t = tonumber(tostring(v("icmp.type")))
        local c = tonumber(tostring(v("icmp.code") or "0"))
        local tname = ICMP_TYPES[t] or ("ICMP type " .. tostring(t))
        if t == 3 then
            local reason = ICMP_UNREACH[c] or ("code " .. tostring(c))
            what = string.format("%s reports: destination unreachable - %s", S(src), reason)
            problems[#problems + 1] = "Unreachable: " .. reason
        elseif t == 8 then
            what = string.format("%s pings %s", S(src), S(dst))
        elseif t == 0 then
            what = string.format("%s replies to ping from %s", S(src), S(dst))
        else
            what = tname
        end
        details[#details + 1] = { "Message", tname }
    elseif not what and has("icmpv6.type") then
        local t = tonumber(tostring(v("icmpv6.type")))
        what = "IPv6 control: " .. (ICMPV6_TYPES[t] or ("ICMPv6 type " .. tostring(t)))
    end

    -- TCP (connection level) ------------------------------------------
    local conn = {}
    if is_tcp then
        local syn = truthy(v("tcp.flags.syn"))
        local ack = truthy(v("tcp.flags.ack"))
        local fin = truthy(v("tcp.flags.fin"))
        local rst = truthy(v("tcp.flags.reset"))
        local psh = truthy(v("tcp.flags.push"))
        local plen = tonumber(tostring(v("tcp.len") or "0")) or 0
        local port_txt = string.format("port %s%s", tostring(dport), service_name(dport) and (" (" .. service_name(dport) .. ")") or "")

        local state, meaning
        if syn and not ack then
            tcpf = "S"
            state, meaning = "SYN", "Step 1/3: asking to open a connection"
            what = what or string.format("%s wants to open a connection to %s on %s", S(src), S(dst), port_txt)
            local p = tonumber(tostring(dport))
            local RISKY = {
                [4444] = "port 4444 is the default for many hacking tools (e.g. Metasploit backdoors)",
                [1337] = "port 1337 is commonly used by backdoors and hacking tools",
                [31337] = "port 31337 is a classic backdoor port",
                [6667] = "port 6667 (IRC) is often used by botnets to receive commands",
                [6666] = "port 6666 is often used by botnets and malware",
                [23] = "Telnet (port 23) sends everything, including passwords, unencrypted",
                [2323] = "port 2323 (alt Telnet) is targeted by IoT malware",
                [5900] = "VNC remote control (port 5900) is often unencrypted",
            }
            if p and RISKY[p] then
                alerts[#alerts + 1] = "Connection attempt on a risky port: " .. RISKY[p]
            end
            local dc = dst and classify(dst) or ""
            local sc = src and classify(src) or ""
            if (p == 445 or p == 139 or p == 135) and dc == "internet" then
                alerts[#alerts + 1] = "Windows file sharing (port " .. p .. ") going out to the internet - this is normally blocked"
            end
            if (p == 3389 or p == 22 or p == 445) and sc == "internet" and dc ~= "internet" then
                alerts[#alerts + 1] = "Someone on the internet is trying to reach a remote-access/file-sharing port (" .. p .. ") on your network"
            end
        elseif syn and ack then
            tcpf = "SA"
            state, meaning = "SYN + ACK", "Step 2/3: accepting the connection"
            what = what or string.format("%s accepts the connection from %s", S(src), S(dst))
        elseif rst then
            tcpf = "R"
            state, meaning = "RST", "Connection forcibly closed / refused"
            what = what or string.format("%s abruptly resets the connection with %s", S(src), S(dst))
            problems[#problems + 1] = "Connection reset (refused or aborted)"
        elseif fin then
            tcpf = "F"
            state, meaning = "FIN", "Politely closing the connection"
            what = what or string.format("%s is closing its connection with %s", S(src), S(dst))
        elseif has("tcp.analysis.keep_alive") or has("tcp.analysis.keep_alive_ack")
            or (plen == 1 and ack and top == "TCP") then
            tcpf = "A"
            noise = true
            state, meaning = "Keep-alive", "Checks that the connection is still open"
            what = what or string.format("%s checks its connection with %s is still alive", S(src), S(dst))
        elseif plen > 0 then
            tcpf = "D"
            state, meaning = psh and "Data (PUSH)" or "Data", "Carries " .. bytes(plen) .. " of data"
            local sp, dp = tonumber(tostring(sport)), tonumber(tostring(dport))
            local tls_port = sp == 443 or dp == 443 or sp == 8443 or dp == 8443 or sp == 993 or dp == 993
            if tls_port then secure_override = true end
            if not what and has("tcp.reassembled_in") then
                noise = true
                what = string.format("%s sends part of a larger %smessage to %s (%s, completed in packet #%s)",
                    S(src), tls_port and "encrypted " or "", S(dst), bytes(plen), tostring(v("tcp.reassembled_in")))
            elseif not what and tls_port then
                what = string.format("Encrypted data from %s to %s (%s) - contents are hidden by encryption",
                    S(src), S(dst), bytes(plen))
            end
            what = what or string.format("%s sends %s to %s%s", S(src), bytes(plen), S(dst),
                svc and (" via " .. svc) or "")
        elseif ack then
            tcpf = "A"
            noise = true
            state, meaning = "ACK", "Confirms data was received (no data inside)"
            what = what or string.format("%s confirms it received data from %s", S(src), S(dst))
        end

        conn[#conn + 1] = { "Type", "TCP (reliable connection)" }
        if state then conn[#conn + 1] = { "Flags", state .. " - " .. meaning } end
        conn[#conn + 1] = { "Data inside", bytes(plen) }
        if v("tcp.stream") then conn[#conn + 1] = { "Conversation #", tostring(v("tcp.stream")) .. "  (filter: tcp.stream == " .. tostring(v("tcp.stream")) .. ")" } end
        if v("tcp.seq") then conn[#conn + 1] = { "Sequence no.", tostring(v("tcp.seq")) } end
        if ack and v("tcp.ack") then conn[#conn + 1] = { "Ack no.", tostring(v("tcp.ack")) } end
        if v("tcp.window_size") then conn[#conn + 1] = { "Receive window", bytes(v("tcp.window_size")) } end
        if v("tcp.analysis.ack_rtt") then
            conn[#conn + 1] = { "Round-trip time", string.format("%.1f ms", (tonumber(tostring(v("tcp.analysis.ack_rtt"))) or 0) * 1000) }
        end

        if has("tcp.analysis.retransmission") or has("tcp.analysis.fast_retransmission") then
            problems[#problems + 1] = "Retransmission: this data was sent again (it was lost or delayed)"
        end
        if has("tcp.analysis.duplicate_ack") then problems[#problems + 1] = "Duplicate ACK: receiver is missing some data" end
        if has("tcp.analysis.zero_window") then problems[#problems + 1] = "Zero window: receiver is overloaded and asked to pause" end
        if has("tcp.analysis.lost_segment") then problems[#problems + 1] = "Some earlier data was not captured or was lost" end
        if has("tcp.analysis.out_of_order") then problems[#problems + 1] = "Arrived out of order" end
    elseif is_udp then
        conn[#conn + 1] = { "Type", "UDP (fast, no connection)" }
        if v("udp.length") then conn[#conn + 1] = { "Datagram size", bytes(v("udp.length")) } end
        if v("udp.stream") then conn[#conn + 1] = { "Conversation #", tostring(v("udp.stream")) .. "  (filter: udp.stream == " .. tostring(v("udp.stream")) .. ")" } end
        if not what and (tonumber(tostring(sport)) == 443 or tonumber(tostring(dport)) == 443) then
            what = string.format("Encrypted QUIC (HTTP/3) traffic %s -> %s (%s) - contents are hidden by encryption",
                S(src), S(dst), bytes(v("udp.length")))
            svc = "QUIC / HTTP/3 (secure web)"
            top = "QUIC"
        end
        what = what or string.format("%s sends a UDP message to %s%s", S(src), S(dst), svc and (" via " .. svc) or "")
    end

    -- fallback ---------------------------------------------------------
    if not what then
        local info = tostring(pinfo.cols.info or "")
        if top == "IGMP" then
            what = string.format("%s tells the router which group (multicast) traffic it wants to receive", S(src))
        elseif top == "VRRP" then
            what = string.format("Router %s announces it is the active gateway for this network", S(src))
        elseif top == "STP" then
            what = "Network switch housekeeping (Spanning Tree) - keeps the network loop-free"
        elseif top == "LLDP" or top == "CDP" then
            what = "A network device advertises what it is (" .. top .. ")"
        elseif top == "IP" or top == "IPV6" then
            what = string.format("Piece of a larger IP packet %s -> %s (fragment or unknown content)", S(src), S(dst))
        elseif top == "ETH" then
            what = "Low-level network frame with no recognised content"
        elseif info ~= "" and info ~= "(info)" then
            what = top .. ": " .. info
        else
            what = string.format("%s message from %s to %s", top, S(src), S(dst))
        end
    end

    -----------------------------------------------------------------------
    -- Collect everything into one "card"
    -----------------------------------------------------------------------
    local overview = {
        { "Packet #", tostring(v("frame.number")) },
        { "Captured at", d("frame.time") },
        { "Since start", v("frame.time_relative") and string.format("%.6f s", tonumber(tostring(v("frame.time_relative"))) or 0) or nil },
        { "Size", bytes(v("frame.len")) },
        { "Protocol", top },
        { "Direction", (src and dst) and direction(src, dst) or nil },
    }

    local function endpoint_txt(ip, port)
        local txt = ip or "?"
        if port then
            local sn = service_name(port)
            txt = txt .. "  port " .. tostring(port) .. (sn and (" (" .. sn .. ")") or "")
        end
        return txt
    end
    local function mac_txt(macf, resf)
        local mac = v(macf) and tostring(v(macf)) or nil
        if not mac then return nil end
        local res = d(resf)
        return mac .. ((res and res ~= mac) and ("  (" .. res .. ")") or "")
    end
    local from_txt = endpoint_txt(src, sport)
    local to_txt = endpoint_txt(dst, dport)
    local ttl = v("ip.ttl") or v("ipv6.hlim")
    local who = {
        { "From", from_txt },
        { "From is", src and classify(src) or nil },
        { "From MAC", mac_txt("eth.src", "eth.src_resolved") },
        { "To", to_txt },
        { "To is", dst and classify(dst) or nil },
        { "To MAC", mac_txt("eth.dst", "eth.dst_resolved") },
        { "Service", svc },
        { "Hops left (TTL)", ttl and tostring(ttl) or nil },
    }

    local sections = {
        { "Overview", overview },
        { "Who is talking", who },
    }
    if #conn > 0 then sections[#sections + 1] = { "Connection", conn } end
    if #details > 0 then sections[#sections + 1] = { "Details (" .. top .. ")", details } end

    -- remember names learned from this packet ---------------------------
    for _, nm in ipairs(names) do learned[nm[1]] = nm[2] end

    -- patterns across packets: port scans, network sweeps, ARP spoofing --
    if tcpf == "S" and src and dst and dport then
        local sc = setcount(scans, src .. ">" .. dst, tostring(dport))
        if sc.n >= 15 then
            alerts[#alerts + 1] = string.format("Port scan: %s probed %d different ports on %s", src, sc.n, dst)
        end
        if classify(dst):find("local") then
            local sw = setcount(sweeps, src .. ":" .. tostring(dport), dst)
            if sw.n >= 15 then
                alerts[#alerts + 1] = string.format("Network sweep: %s is probing port %s on %d local devices",
                    src, tostring(dport), sw.n)
            end
        end
    end
    if arpmac and arpmac ~= "?" and src then
        local am = setcount(arpmacs, src, arpmac)
        if am.n >= 2 then
            local macs = {}
            for k in pairs(am) do if k ~= "n" then macs[#macs + 1] = k end end
            table.sort(macs)
            alerts[#alerts + 1] = string.format("Possible ARP spoofing: %s is claimed by %d different devices (%s)",
                src, am.n, table.concat(macs, ", "))
        end
    end

    -- friendly names instead of raw addresses ----------------------------
    local srcname, srcrole = name_of(src)
    local dstname, dstrole = name_of(dst)
    what = swap_ip(what, src, srcname, srcrole)
    what = swap_ip(what, dst, dstname, dstrole)

    -- plain-text logins on old protocols ---------------------------------
    local fcmd = v("ftp.request.command") and tostring(v("ftp.request.command")):upper() or nil
    if fcmd == "USER" or fcmd == "PASS" then
        alerts[#alerts + 1] = "FTP login sent without encryption - the username/password can be read by anyone on the network"
    end
    local pcmd = v("pop.request.command") and tostring(v("pop.request.command")):upper() or nil
    if pcmd == "USER" or pcmd == "PASS" then
        alerts[#alerts + 1] = "Email (POP3) login sent without encryption"
    end
    local ireq = v("imap.request") and tostring(v("imap.request")):upper() or nil
    if ireq and ireq:find("LOGIN") then
        alerts[#alerts + 1] = "Email (IMAP) login sent without encryption"
    end
    local scmd = v("smtp.req.command") and tostring(v("smtp.req.command")):upper() or nil
    if scmd == "AUTH" and not has("tls.record.content_type") then
        alerts[#alerts + 1] = "Email (SMTP) login sent without encryption"
    end
    if has("telnet") then
        alerts[#alerts + 1] = "Telnet session - everything typed, including passwords, is unencrypted"
    end

    -- background chatter that the viewer hides by default ---------------
    local NOISY = { ARP = true, MDNS = true, LLMNR = true, NBNS = true, SSDP = true, IGMP = true,
                    VRRP = true, STP = true, LLDP = true, CDP = true, ETH = true, BROWSER = true,
                    IP = true, IPV6 = true, PRP = true, LOOP = true }
    if NOISY[top] then noise = true end
    if top == "ICMPV6" then
        local t6 = tonumber(tostring(v("icmpv6.type") or "0")) or 0
        if t6 >= 130 and t6 <= 143 then noise = true end
    end
    if top == "UDP" and not svc and dst and (classify(dst):find("broadcast") or classify(dst):find("multicast")) then
        noise = true
    end
    if #problems > 0 or #alerts > 0 then noise = false end

    -- category, used by the clean viewer for colours
    local kind = "other"
    if secure_override and (top == "TCP" or top:find("TLS")) then kind = "secure"
    elseif top == "DNS" or top == "MDNS" or top == "LLMNR" or top == "NBNS" then kind = "dns"
    elseif top == "HTTP" then kind = "web"
    elseif top:find("TLS") or top == "QUIC" or top == "SSL" then kind = "secure"
    elseif top == "ARP" or top == "ICMP" or top == "ICMPV6" or top == "DHCP" or top == "SSDP" or top == "DHCPV6"
        or top == "IGMP" or top == "VRRP" or top == "STP" or top == "LLDP" or top == "CDP" then kind = "network"
    elseif top == "TCP" or top == "UDP" then kind = "transport" end
    local cat = (#problems > 0) and "problem" or kind

    -----------------------------------------------------------------------
    -- Render: Wireshark tree
    -----------------------------------------------------------------------
    local root = tree:add(cv, tvb:range(0, 0), "Clean View:  " .. what)
    root:add(f_what, tvb:range(0, 0), what)
    if #alerts > 0 then
        local a = section(root, tvb, "!! Security alerts (" .. #alerts .. ")")
        for _, al in ipairs(alerts) do a:add(f_alert, tvb:range(0, 0), al) end
    end
    if #problems > 0 then
        local p = section(root, tvb, "!! Problems (" .. #problems .. ")")
        for _, pr in ipairs(problems) do p:add(f_problem, tvb:range(0, 0), pr) end
    end
    for _, sct in ipairs(sections) do
        local st = section(root, tvb, sct[1])
        for _, kv in ipairs(sct[2]) do line(st, tvb, kv[1], kv[2]) end
    end
    root:add(f_from, tvb:range(0, 0), from_txt):set_hidden(true)
    root:add(f_to, tvb:range(0, 0), to_txt):set_hidden(true)
    if svc then root:add(f_service, tvb:range(0, 0), svc):set_hidden(true) end
    local KIND_LABEL = { secure = "Encrypted", dns = "Name lookup", transport = "Connection",
                         network = "Network upkeep", web = "Unencrypted web", other = "Other" }
    root:add(f_srcname, tvb:range(0, 0), srcname or src or "?"):set_hidden(true)
    root:add(f_dstname, tvb:range(0, 0), dstname or dst or "?"):set_hidden(true)
    root:add(f_kind, tvb:range(0, 0), KIND_LABEL[kind] or kind):set_hidden(true)
    if noise then root:add(f_noise, tvb:range(0, 0), true):set_hidden(true) end

    -----------------------------------------------------------------------
    -- Render: one-line JSON for the Clean Viewer app (hidden in Wireshark)
    -----------------------------------------------------------------------
    local function js(s)
        s = tostring(s)
        s = s:gsub('[%c"\\]', function(ch)
            if ch == '"' then return '\\"' end
            if ch == '\\' then return '\\\\' end
            return string.format("\\u%04x", ch:byte())
        end)
        return '"' .. s .. '"'
    end
    local function rows_json(rows)
        local t = {}
        for _, kv in ipairs(rows) do
            if kv[2] ~= nil and kv[2] ~= "" then t[#t + 1] = "[" .. js(kv[1]) .. "," .. js(kv[2]) .. "]" end
        end
        return "[" .. table.concat(t, ",") .. "]"
    end
    local sj = {}
    for _, sct in ipairs(sections) do
        sj[#sj + 1] = '{"title":' .. js(sct[1]) .. ',"rows":' .. rows_json(sct[2]) .. "}"
    end
    local pj = {}
    for _, pr in ipairs(problems) do pj[#pj + 1] = js(pr) end
    local aj = {}
    for _, a in ipairs(alerts) do aj[#aj + 1] = js(a) end
    local nj = {}
    for _, nm in ipairs(names) do nj[#nj + 1] = "[" .. js(nm[1]) .. "," .. js(nm[2]) .. "]" end
    local card = "{" ..
        '"no":' .. (tonumber(tostring(v("frame.number"))) or 0) ..
        ',"t":' .. (tonumber(tostring(v("frame.time_relative") or "0")) or 0) ..
        ',"len":' .. (tonumber(tostring(v("frame.len") or "0")) or 0) ..
        ',"src":' .. js(src or (v("eth.src") and tostring(v("eth.src"))) or "?") ..
        ',"dst":' .. js(dst or (v("eth.dst") and tostring(v("eth.dst"))) or "?") ..
        ',"sport":' .. js(sport and tostring(sport) or "") ..
        ',"dport":' .. js(dport and tostring(dport) or "") ..
        ',"proto":' .. js(top) ..
        ',"cat":' .. js(cat) ..
        ',"svc":' .. js(svc or "") ..
        ',"stream":' .. js((v("tcp.stream") and ("tcp:" .. tostring(v("tcp.stream")))) or (v("udp.stream") and ("udp:" .. tostring(v("udp.stream")))) or "") ..
        ',"what":' .. js(what) ..
        ',"problems":[' .. table.concat(pj, ",") .. "]" ..
        ',"alerts":[' .. table.concat(aj, ",") .. "]" ..
        ',"names":[' .. table.concat(nj, ",") .. "]" ..
        ',"kind":' .. js(kind) ..
        ',"noise":' .. (noise and "true" or "false") ..
        ',"tcpf":' .. js(tcpf) ..
        ',"arpmac":' .. js(arpmac or "") ..
        ',"srcname":' .. js(srcname or "") ..
        ',"dstname":' .. js(dstname or "") ..
        ',"sections":[' .. table.concat(sj, ",") .. "]" ..
        "}"
    root:add(f_card, tvb:range(0, 0), card):set_hidden(true)
end

register_postdissector(cv)
