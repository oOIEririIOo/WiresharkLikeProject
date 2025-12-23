#include "crow.h"
#include <pcap.h>
#include <iostream>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <csignal>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <deque>

// --- 全局资源 ---
std::mutex mtx;
std::vector<crow::websocket::connection*> active_users;
std::atomic<pcap_t*> global_handle{nullptr};
std::thread* capture_thread = nullptr;
std::chrono::time_point<std::chrono::steady_clock> start_time;
std::atomic<uint64_t> packet_idx{0};

std::vector<crow::json::wvalue> packet_push_buffer;
std::mutex push_buffer_mtx;

struct RawPacket {
    struct pcap_pkthdr header;
    std::vector<u_char> data;
};
std::deque<RawPacket> global_raw_buffer;
std::mutex raw_buffer_mtx;
const size_t MAX_RAW_BUFFER_SIZE = 5000; // 后端内存保留最近5000条报文

struct PacketStats {
    std::atomic<uint64_t> tcp{0}, udp{0}, arp{0}, icmp{0}, http{0}, other{0}, total{0};
    void reset() { tcp = 0; udp = 0; arp = 0; icmp = 0; http = 0; other = 0; total = 0; }
} g_stats;

// --- 工具函数 ---
std::string format_mac(const u_char* mac) {
    std::stringstream ss;
    for (int i = 0; i < 6; ++i) ss << std::setw(2) << std::setfill('0') << std::hex << (int)mac[i] << (i < 5 ? ":" : "");
    return ss.str();
}

std::string format_ip(const u_char* ip) {
    return std::to_string((int)ip[0]) + "." + std::to_string((int)ip[1]) + "." +
           std::to_string((int)ip[2]) + "." + std::to_string((int)ip[3]);
}

std::string to_hex_string(const u_char* data, int len) {
    std::stringstream ss;
    for (int i = 0; i < len; i += 16) {
        ss << std::setw(4) << std::setfill('0') << std::hex << i << "  ";

        // 打印 16 个十六进制字节
        for (int j = 0; j < 16; ++j) {
            if (i + j < len) {
                ss << std::setw(2) << std::setfill('0') << std::hex << (int)data[i + j] << " ";
            } else {
                ss << "   ";
            }
            if (j == 7) ss << " ";
        }

        ss << "  ";

        for (int j = 0; j < 16; ++j) {
            if (i + j < len) {
                char c = data[i + j];
                if (c >= 32 && c <= 126) ss << c;
                else ss << ".";
            }
        }
        ss << "\n";
    }
    return ss.str();
}

void packet_handler(u_char* param, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    if (!pkt_data || header->caplen < 14) return;
    // --- 保存原始数据包 ---
    {
        std::lock_guard<std::mutex> lock(raw_buffer_mtx);
        RawPacket rp;
        rp.header = *header;
        rp.data.assign(pkt_data, pkt_data + header->caplen);
        global_raw_buffer.push_back(std::move(rp));
        if (global_raw_buffer.size() > MAX_RAW_BUFFER_SIZE) {
            global_raw_buffer.pop_front();
        }
    }

    auto now = std::chrono::steady_clock::now();
    std::chrono::duration<double> diff = now - start_time;

    crow::json::wvalue p;
    p["no"] = ++packet_idx;
    p["time"] = diff.count();
    p["len"] = (int)header->len;
    p["raw"] = to_hex_string(pkt_data, header->caplen > 512 ? 512 : header->caplen);

    crow::json::wvalue tree = crow::json::wvalue::object();
    std::string src_mac = format_mac(pkt_data + 6);
    std::string dst_mac = format_mac(pkt_data);
    uint16_t eth_type = (pkt_data[12] << 8) | pkt_data[13];

    tree["eth_src"] = src_mac;
    tree["eth_dst"] = dst_mac;
    tree["eth_type"] = (int)eth_type;

    std::string src_addr = src_mac;
    std::string dst_addr = dst_mac;
    std::string proto = "Unknown";
    std::string info = "Ethernet Frame";

if (eth_type == 0x0806) { // ARP
        proto = "ARP"; g_stats.arp++;

        // 提取核心字段
        uint16_t htype = (pkt_data[14] << 8) | pkt_data[15];
        uint16_t ptype = (pkt_data[16] << 8) | pkt_data[17];
        uint8_t hlen = pkt_data[18];
        uint8_t plen = pkt_data[19];
        uint16_t opcode = (pkt_data[20] << 8) | pkt_data[21];

        // 地址信息
        std::string sha = format_mac(pkt_data + 22);
        std::string spa = format_ip(pkt_data + 28);
        std::string tha = format_mac(pkt_data + 34);
        std::string tpa = format_ip(pkt_data + 40);

        src_addr = spa;
        dst_addr = tpa;

        // 存入 Tree 对象供前端展开
        tree["arp_htype"] = (htype == 1 ? "Ethernet (1)" : std::to_string(htype));
        tree["arp_ptype"] = (ptype == 0x0800 ? "IPv4 (0x0800)" : std::to_string(ptype));
        tree["arp_hlen"] = (int)hlen;
        tree["arp_plen"] = (int)plen;
        tree["arp_op"] = (opcode == 1 ? "request (1)" : (opcode == 2 ? "reply (2)" : std::to_string(opcode)));
        tree["arp_sha"] = sha;
        tree["arp_spa"] = spa;
        tree["arp_tha"] = tha;
        tree["arp_tpa"] = tpa;

        // 设置摘要信息
        if (opcode == 1) {
            info = "Who has " + tpa + "? Tell " + spa;
        } else if (opcode == 2) {
            info = spa + " is at " + sha;
        } else {
            info = "ARP Unknown Opcode";
        }
    }
    else if (eth_type == 0x0800) { //IPv4 层深度解析
        int ihl = (pkt_data[14] & 0x0F) * 4;
        int ip_proto = pkt_data[23];
        src_addr = format_ip(pkt_data + 26);
        dst_addr = format_ip(pkt_data + 30);

        // 写入 IP 树字段
        tree["ip_src"] = src_addr;
        tree["ip_dst"] = dst_addr;
        tree["ip_ver"] = 4;
        tree["ip_ttl"] = (int)pkt_data[22];
        tree["ip_ihl"] = ihl;
        tree["ip_proto_val"] = ip_proto;

        // TCP 协议分支 (包含 HTTP)
        if (ip_proto == 6) {
            int toff = 14 + ihl;
            uint16_t sp = (pkt_data[toff] << 8) | pkt_data[toff + 1];
            uint16_t dp = (pkt_data[toff + 2] << 8) | pkt_data[toff + 3];
            uint32_t seq = (uint32_t)((pkt_data[toff+4]<<24)|(pkt_data[toff+5]<<16)|(pkt_data[toff+6]<<8)|pkt_data[toff+7]);
            uint32_t ack = (uint32_t)((pkt_data[toff+8]<<24)|(pkt_data[toff+9]<<16)|(pkt_data[toff+10]<<8)|pkt_data[toff+11]);
            int tcp_hl = (pkt_data[toff + 12] >> 4) * 4;
            unsigned char flags = pkt_data[toff + 13];
            uint16_t win = (pkt_data[toff + 14] << 8) | pkt_data[toff + 15];

            proto = "TCP";
            tree["tcp_sp"] = (int)sp;
            tree["tcp_dp"] = (int)dp;
            tree["tcp_seq"] = seq;
            tree["tcp_ack"] = ack;
            tree["tcp_flags"] = (int)flags;
            tree["tcp_win"] = (int)win;
            tree["tcp_hl"] = tcp_hl;

            // 设置 TCP 摘要信息
            std::stringstream ss;
            ss << sp << " -> " << dp << " ["
               << ((flags & 0x02) ? "SYN" : "")
               << ((flags & 0x10) ? "ACK" : "")
               << "] Seq=" << seq << " Win=" << win;
            info = ss.str();

            // HTTP
            int payload_off = toff + tcp_hl;
            int payload_len = header->caplen - payload_off;
            if (payload_len > 0) {
                const u_char* payload = pkt_data + payload_off;
                std::string content(reinterpret_cast<const char*>(payload), (payload_len > 500 ? 500 : payload_len));

                if (content.find("GET ") == 0 || content.find("POST ") == 0 ||
                    content.find("HTTP/1.1") == 0 || content.find("HTTP/1.0") == 0) {

                    proto = "HTTP";
                    g_stats.http++;
                    size_t first_line_end = content.find("\r\n");
                    if (first_line_end != std::string::npos) {
                        std::string first_line = content.substr(0, first_line_end);
                        tree["http_first_line"] = first_line;
                        info = "HTTP: " + first_line;
                    }
                    // 头部解析
                    crow::json::wvalue::list headers;
                    size_t h_pos = first_line_end + 2;
                    size_t b_sep = content.find("\r\n\r\n");
                    std::string h_str = content.substr(h_pos, (b_sep != std::string::npos ? b_sep - h_pos : std::string::npos));
                    std::stringstream hss(h_str);
                    std::string h_line;
                    while (std::getline(hss, h_line) && h_line != "\r") {
                        if (!h_line.empty() && h_line.back() == '\r') h_line.pop_back();
                        if (!h_line.empty()) headers.push_back(h_line);
                    }
                    tree["http_headers"] = std::move(headers);
                } else {
                    g_stats.tcp++;
                }
            } else {
                g_stats.tcp++;
            }
        }
        //  UDP 协议分支 (包含 DNS 识别)
        else if (ip_proto == 17) {
            proto = "UDP"; g_stats.udp++;
            int uoff = 14 + ihl;
            uint16_t sp = (pkt_data[uoff] << 8) | pkt_data[uoff+1];
            uint16_t dp = (pkt_data[uoff+2] << 8) | pkt_data[uoff+3];
            uint16_t ulen = (pkt_data[uoff+4] << 8) | pkt_data[uoff+5];
            uint16_t ucheck = (pkt_data[uoff+6] << 8) | pkt_data[uoff+7];

            tree["udp_sp"] = (int)sp;
            tree["udp_dp"] = (int)dp;
            tree["udp_len"] = (int)ulen;
            tree["udp_check"] = (int)ucheck;

            info = std::to_string(sp) + " -> " + std::to_string(dp) + " Len=" + std::to_string(ulen);

            if (sp == 53 || dp == 53) {
                proto = "DNS";
            }
        }
        // ICMP 协议分支
        else if (ip_proto == 1) {
            std::cout << "ICMP Packet Captured!" << std::endl;
            proto = "ICMP"; g_stats.icmp++;
            int ioff = 14 + ihl;
            uint8_t type = pkt_data[ioff];
            uint8_t code = pkt_data[ioff + 1];
            uint16_t checksum = (pkt_data[ioff + 2] << 8) | pkt_data[ioff + 3];

            tree["icmp_type"] = (int)type;
            tree["icmp_code"] = (int)code;
            tree["icmp_check"] = (int)checksum;

            std::string type_str = "Unknown";
            if (type == 8) type_str = "Echo (ping) request";
            else if (type == 0) type_str = "Echo (ping) reply";
            else if (type == 3) type_str = "Destination unreachable";
            else if (type == 11) type_str = "Time exceeded";
            tree["icmp_type_str"] = type_str;

            if (type == 8 || type == 0) {
                uint16_t id = (pkt_data[ioff + 4] << 8) | pkt_data[ioff + 5];
                uint16_t seq = (pkt_data[ioff + 6] << 8) | pkt_data[ioff + 7];
                tree["icmp_id"] = (int)id;
                tree["icmp_seq"] = (int)seq;
                info = "ICMP " + type_str + " (id=0x" + to_hex_string(pkt_data + ioff + 4, 2) + ", seq=" + std::to_string(seq) + ")";
            } else {
                info = "ICMP " + type_str + " (type=" + std::to_string(type) + ", code=" + std::to_string(code) + ")";
            }
        }
    }else if (eth_type == 0x86DD) { // IPv6 支持
    int next_header = pkt_data[20];

    src_addr = "IPv6_Source";
    dst_addr = "IPv6_Dest";
if (next_header == 58) { // ICMPv6
    proto = "ICMPv6";
    g_stats.icmp++;

    int v6_off = 54;
    uint8_t icmp_type = pkt_data[v6_off];
    uint8_t icmp_code = pkt_data[v6_off + 1];
    uint16_t checksum = (pkt_data[v6_off + 2] << 8) | pkt_data[v6_off + 3];

    tree["icmp_type"] = (int)icmp_type;
    tree["icmp_code"] = (int)icmp_code;
    tree["icmp_check"] = (int)checksum;

    std::string type_str = "ICMPv6 Unknown";
    if (icmp_type == 128) {
        type_str = "Echo (ping) Request";
        uint16_t id = (pkt_data[v6_off + 4] << 8) | pkt_data[v6_off + 5];
        uint16_t seq = (pkt_data[v6_off + 6] << 8) | pkt_data[v6_off + 7];
        tree["icmp_id"] = (int)id;
        tree["icmp_seq"] = (int)seq;
    }
    else if (icmp_type == 129) {
        type_str = "Echo (ping) Reply";
        uint16_t id = (pkt_data[v6_off + 4] << 8) | pkt_data[v6_off + 5];
        uint16_t seq = (pkt_data[v6_off + 6] << 8) | pkt_data[v6_off + 7];
        tree["icmp_id"] = (int)id;
        tree["icmp_seq"] = (int)seq;
    }
    else if (icmp_type == 135) type_str = "Neighbor Solicitation";
    else if (icmp_type == 136) type_str = "Neighbor Advertisement";

    tree["icmp_type_str"] = type_str;
    info = "ICMPv6 " + type_str;
}
}

    g_stats.total++;
    p["src"] = src_addr; p["dst"] = dst_addr; p["proto"] = proto; p["info"] = info; p["tree"] = std::move(tree);
    p["len_range"] = (header->len < 64) ? "<64" : (header->len < 1500 ? "64-1500" : ">1500");

    std::lock_guard<std::mutex> lock(push_buffer_mtx);
    packet_push_buffer.push_back(std::move(p));
}

// --- 资源管理 ---
void stop_capture() {
    pcap_t* handle = global_handle.load();
    if (handle) { pcap_breakloop(handle); global_handle.store(nullptr); }
    if (capture_thread && capture_thread->joinable()) {
        capture_thread->join(); delete capture_thread; capture_thread = nullptr;
    }
}

int main() {
    crow::SimpleApp app;

    CROW_ROUTE(app, "/")
([]() {
    std::ifstream ifs("index.html");
    if (!ifs.is_open()) {
        return crow::response(404, "Fatal: index.html not found! ");
    }
    std::stringstream buffer;
    buffer << ifs.rdbuf();
    return crow::response(buffer.str());
});

    CROW_ROUTE(app, "/api/save")
    ([]() {
        std::lock_guard<std::mutex> lock(raw_buffer_mtx);
        if (global_raw_buffer.empty()) return crow::response(400, "Buffer is empty");

        std::string filename = "captured_" + std::to_string(std::time(0)) + ".pcap";

        pcap_t* dead_handle = pcap_open_dead(DLT_EN10MB, 65535);
        pcap_dumper_t* dumper = pcap_dump_open(dead_handle, filename.c_str());

        if (dumper) {
            for (const auto& pkt : global_raw_buffer) {
                pcap_dump((u_char*)dumper, &pkt.header, pkt.data.data());
            }
            pcap_dump_close(dumper);
            pcap_close(dead_handle);

            return crow::response(200, "Successfully saved to: " + filename);
        }

        if (dead_handle) pcap_close(dead_handle);
        return crow::response(500, "Failed to create pcap file");
    });

    CROW_WEBSOCKET_ROUTE(app, "/ws")
        .onopen([&](crow::websocket::connection& conn) {
            char err[PCAP_ERRBUF_SIZE]; pcap_if_t *alldevs; pcap_findalldevs(&alldevs, err);
            crow::json::wvalue list; list["type"] = "list"; int i = 0;
            for (auto d = alldevs; d; d = d->next) {
                list["data"][i]["id"] = i;
                list["data"][i]["desc"] = d->description ? d->description : d->name; i++;
            }
            conn.send_text(list.dump()); pcap_freealldevs(alldevs);
            std::lock_guard<std::mutex> _(mtx); active_users.push_back(&conn);
        })
        .onmessage([&](crow::websocket::connection& conn, const std::string& data, bool is_binary) {
            auto msg = crow::json::load(data);
            if (msg && msg["cmd"].s() == "start") {
                g_stats.reset();
                stop_capture();
                { std::lock_guard<std::mutex> l(raw_buffer_mtx); global_raw_buffer.clear(); } // 开始时清空历史缓冲区

                packet_idx = 0; start_time = std::chrono::steady_clock::now();
                int idx = (int)msg["device_index"].i();
                std::string filter_exp = msg.has("filter") ? std::string(msg["filter"].s()) : "";

                capture_thread = new std::thread([idx, filter_exp]() {
                    char err[PCAP_ERRBUF_SIZE]; pcap_if_t *alldevs, *s; pcap_findalldevs(&alldevs, err);
                    s = alldevs; for(int i=0; i<idx && s; i++) s = s->next;
                    if (s) {
                        pcap_t* h = pcap_open_live(s->name, 65536, 1, 100, err);
                        if (h) {
                            if (!filter_exp.empty()) {
                                struct bpf_program fcode;
                                if (pcap_compile(h, &fcode, filter_exp.c_str(), 1, PCAP_NETMASK_UNKNOWN) != -1) {
                                    pcap_setfilter(h, &fcode); pcap_freecode(&fcode);
                                }
                            }
                            global_handle.store(h); pcap_loop(h, 0, packet_handler, NULL); pcap_close(h);
                        }
                    }
                    pcap_freealldevs(alldevs);
                });
            }
        });

    // 定时推送线程
    std::thread ticker([&]() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::vector<crow::json::wvalue> b;
        {
            std::lock_guard<std::mutex> l(push_buffer_mtx);
            if (packet_push_buffer.empty()) continue;
            b.swap(packet_push_buffer);
        }

        crow::json::wvalue msg;
        msg["type"] = "batch";
        msg["data"] = std::move(b);

        // 构建统计对象
        crow::json::wvalue s_json;
        s_json["tcp"] = (uint64_t)g_stats.tcp;
        s_json["udp"] = (uint64_t)g_stats.udp;
        s_json["arp"] = (uint64_t)g_stats.arp;
        s_json["icmp"] = (uint64_t)g_stats.icmp;
        s_json["http"] = (uint64_t)g_stats.http;
        s_json["total"] = (uint64_t)g_stats.total;

        msg["stats"] = std::move(s_json);

        // 推送给所有前端
        std::lock_guard<std::mutex> l(mtx);
        for (auto u : active_users) u->send_text(msg.dump());
    }
});
    ticker.detach();

    app.port(8080).run();
    return 0;
}