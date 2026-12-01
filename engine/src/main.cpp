#include "ipc_protocol.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <locale>
#include <map>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace kryvnix {

// Compact RFC 6234 SHA-256 implementation (zero external runtime DLLs)
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        bitLen_ = 0;
        bufLen_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buffer_[bufLen_++] = data[i];
            if (bufLen_ == 64) {
                transform();
                bitLen_ += 512;
                bufLen_ = 0;
            }
        }
    }

    std::string finalHex() {
        size_t i = bufLen_;
        buffer_[i++] = 0x80;
        if (bufLen_ < 56) {
            while (i < 56) buffer_[i++] = 0x00;
        } else {
            while (i < 64) buffer_[i++] = 0x00;
            transform();
            std::memset(buffer_.data(), 0, 56);
        }

        bitLen_ += static_cast<uint64_t>(bufLen_) * 8ULL;
        for (int j = 0; j < 8; ++j) {
            buffer_[63 - j] = static_cast<uint8_t>((bitLen_ >> (j * 8)) & 0xFF);
        }
        transform();

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (uint32_t w : state_) {
            oss << std::setw(8) << w;
        }
        return oss.str();
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void transform() {
        static constexpr std::array<uint32_t, 64> k = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };

        uint32_t m[64]{};
        for (int i = 0; i < 16; ++i) {
            m[i] = (uint32_t(buffer_[i * 4]) << 24) | (uint32_t(buffer_[i * 4 + 1]) << 16) |
                   (uint32_t(buffer_[i * 4 + 2]) << 8) | uint32_t(buffer_[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(m[i - 15], 7) ^ rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
            uint32_t s1 = rotr(m[i - 2], 17) ^ rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
            m[i] = m[i - 16] + s0 + m[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + k[i] + m[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> buffer_{};
    uint64_t bitLen_ = 0;
    size_t bufLen_ = 0;
};

// ---------------------------------------------------------------------------
// Process-wide counters (get_status)
// ---------------------------------------------------------------------------
static const std::chrono::steady_clock::time_point g_startTime = std::chrono::steady_clock::now();
static std::atomic<uint64_t> g_requestsServed{0};

static uint64_t uptimeSeconds() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - g_startTime).count());
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------
struct NativeScanResult {
    bool infected = false;
    std::string sha256;
    std::string threatName;
    double entropy = 0.0;
    uint64_t size = 0;
};

struct ScanOutcome {
    bool ok = false;
    std::string error;  // machine-readable, only when !ok
    NativeScanResult result;
};

// Streams the file: SHA-256 + whole-file entropy + pattern rules on the first 256 KB.
static ScanOutcome scanFileChecked(const fs::path& filePath) {
    ScanOutcome out;
    std::error_code ec;

    if (!fs::exists(filePath, ec) || ec) {
        out.error = "file_not_found";
        return out;
    }
    if (!fs::is_regular_file(filePath, ec) || ec) {
        out.error = "not_a_regular_file";
        return out;
    }
    const uint64_t size = static_cast<uint64_t>(fs::file_size(filePath, ec));
    if (ec) {
        out.error = "cannot_read_size";
        return out;
    }
    if (size > ipc::kMaxScanFileBytes) {
        out.error = "file_too_large";
        return out;
    }

    std::ifstream in(filePath, std::ios::binary);
    if (!in) {
        out.error = "cannot_open_file";
        return out;
    }

    Sha256 hasher;
    std::array<uint64_t, 256> freq{};
    std::string head;
    head.reserve(static_cast<size_t>(std::min<uint64_t>(size, 262144ULL)));

    std::vector<char> chunk(64 * 1024);
    uint64_t total = 0;
    while (in) {
        in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const std::streamsize got = in.gcount();
        if (got <= 0) break;
        const uint8_t* bytes = reinterpret_cast<const uint8_t*>(chunk.data());
        hasher.update(bytes, static_cast<size_t>(got));
        for (std::streamsize i = 0; i < got; ++i) freq[bytes[i]]++;
        if (head.size() < 262144) {
            const size_t room = 262144 - head.size();
            head.append(chunk.data(), std::min<size_t>(room, static_cast<size_t>(got)));
        }
        total += static_cast<uint64_t>(got);
    }

    NativeScanResult res;
    res.size = total;
    res.sha256 = hasher.finalHex();
    if (total > 0) {
        double e = 0.0;
        const double len = static_cast<double>(total);
        for (uint64_t c : freq) {
            if (c == 0) continue;
            const double p = static_cast<double>(c) / len;
            e -= p * std::log2(p);
        }
        res.entropy = e;
    }

    const std::string eicar = std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-") + "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    if (res.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" ||
        head.find(eicar) != std::string::npos) {
        res.infected = true;
        res.threatName = "EICAR-Test-File";
    } else if (head.find("KRYVNIX-SIMULATED-THREAT-MARKER") != std::string::npos) {
        res.infected = true;
        res.threatName = "YARA.Kryvnix.TestTrojan";
    } else if (head.find("YOUR FILES HAVE BEEN ENCRYPTED") != std::string::npos) {
        res.infected = true;
        res.threatName = "YARA.Ransomware.NotePattern";
    }

    out.ok = true;
    out.result = res;
    return out;
}

// ---------------------------------------------------------------------------
// Minimal JSON helpers (flat top-level string fields only)
// ---------------------------------------------------------------------------
static void appendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

static bool parseHex4(const std::string& s, size_t pos, uint32_t& value) {
    if (pos + 4 > s.size()) return false;
    uint32_t v = 0;
    for (size_t k = 0; k < 4; ++k) {
        const char c = s[pos + k];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
        else return false;
    }
    value = v;
    return true;
}

// `i` must point at the opening quote. On success `i` is moved just past the closing quote.
static bool parseJsonString(const std::string& s, size_t& i, std::string& out) {
    out.clear();
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        const char c = s[i];
        if (c == '"') {
            ++i;
            return true;
        }
        if (c != '\\') {
            out.push_back(c);
            ++i;
            continue;
        }
        if (i + 1 >= s.size()) return false;
        const char e = s[i + 1];
        i += 2;
        switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                uint32_t cp = 0;
                if (!parseHex4(s, i, cp)) return false;
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                    uint32_t low = 0;
                    if (parseHex4(s, i + 2, low) && low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        i += 6;
                    }
                }
                appendUtf8(out, cp);
                break;
            }
            default: return false;
        }
    }
    return false; // unterminated
}

// Returns all string-valued members of the top-level object.
static std::map<std::string, std::string> parseStringFields(const std::string& json) {
    std::map<std::string, std::string> fields;
    int depth = 0;
    size_t i = 0;
    while (i < json.size()) {
        const char c = json[i];
        if (c == '{' || c == '[') {
            ++depth;
            ++i;
        } else if (c == '}' || c == ']') {
            --depth;
            ++i;
        } else if (c == '"') {
            std::string token;
            if (!parseJsonString(json, i, token)) break;
            if (depth != 1) continue;
            size_t k = i;
            while (k < json.size() && (json[k] == ' ' || json[k] == '\t' || json[k] == '\r' || json[k] == '\n')) ++k;
            if (k < json.size() && json[k] == ':') {
                ++k;
                while (k < json.size() && (json[k] == ' ' || json[k] == '\t' || json[k] == '\r' || json[k] == '\n')) ++k;
                if (k < json.size() && json[k] == '"') {
                    std::string value;
                    size_t m = k;
                    if (parseJsonString(json, m, value)) {
                        fields[token] = value;
                        i = m;
                    } else {
                        break;
                    }
                } else {
                    i = k;
                }
            }
        } else {
            ++i;
        }
    }
    return fields;
}

static std::string jsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char ch : in) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(ch);
                }
        }
    }
    return out;
}

static std::string formatDouble(double v) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::fixed << std::setprecision(4) << v;
    return oss.str();
}

static std::string errorJson(const std::string& error) {
    return std::string("{\"ok\":false,\"error\":\"") + jsonEscape(error) + "\"}";
}

static std::string scanOutcomeJson(const ScanOutcome& o) {
    if (!o.ok) return errorJson(o.error);
    const NativeScanResult& r = o.result;
    std::string json = "{\"ok\":true,\"infected\":";
    json += r.infected ? "true" : "false";
    json += ",\"threatName\":\"" + jsonEscape(r.threatName) + "\"";
    json += ",\"sha256\":\"" + jsonEscape(r.sha256) + "\"";
    json += ",\"entropy\":" + formatDouble(r.entropy);
    json += ",\"size\":" + std::to_string(r.size) + "}";
    return json;
}

static std::string statusJson(const char* mode) {
    std::string json = "{\"ok\":true,\"engineVersion\":\"";
    json += ipc::kEngineVersion;
    json += "\",\"databaseVersion\":\"";
    json += ipc::kDatabaseVersion;
    json += "\",\"uptimeSeconds\":" + std::to_string(uptimeSeconds());
    json += ",\"requestsServed\":" + std::to_string(g_requestsServed.load());
    json += ",\"mode\":\"" + jsonEscape(mode) + "\"}";
    return json;
}

#ifdef _WIN32
// UTF-8 <-> UTF-16 conversions (the *non*-suffixed Win32 functions take an explicit code page).
static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring w(static_cast<size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &w[0], needed) <= 0) {
        return std::wstring();
    }
    return w;
}

static std::string acpToUtf8(const std::string& s) {
    if (s.empty()) return std::string();
    const int wlen = MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (wlen <= 0) return s;
    std::wstring w(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), &w[0], wlen);
    const int ulen = WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen, nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) return s;
    std::string u(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen, &u[0], ulen, nullptr, nullptr);
    return u;
}

static fs::path pathFromUtf8(const std::string& utf8, bool& valid) {
    const std::wstring w = utf8ToWide(utf8);
    valid = !w.empty();
    return fs::path(w);
}
#else
static fs::path pathFromUtf8(const std::string& utf8, bool& valid) {
    valid = !utf8.empty();
    return fs::path(utf8);
}
static std::string acpToUtf8(const std::string& s) { return s; }
#endif

// ---------------------------------------------------------------------------
// Request dispatch
// ---------------------------------------------------------------------------
static std::string handleRequest(const std::string& requestJson) {
    g_requestsServed.fetch_add(1);

    const std::map<std::string, std::string> fields = parseStringFields(requestJson);
    const auto cmdIt = fields.find("command");
    if (cmdIt == fields.end()) return errorJson("invalid_request");
    const std::string& command = cmdIt->second;

    if (command == ipc::kCmdPing) {
        return std::string("{\"ok\":true,\"pong\":true,\"engine\":\"KryvnixNativeCpp\",\"engineVersion\":\"") +
               ipc::kEngineVersion + "\"}";
    }
    if (command == ipc::kCmdGetStatus) {
        return statusJson("C++20 Native Named Pipe Service");
    }
    if (command == ipc::kCmdScanFile) {
        const auto pathIt = fields.find("path");
        if (pathIt == fields.end() || pathIt->second.empty()) return errorJson("missing_path");
        bool valid = false;
        const fs::path p = pathFromUtf8(pathIt->second, valid);
        if (!valid) return errorJson("invalid_path_encoding");
        try {
            return scanOutcomeJson(scanFileChecked(p));
        } catch (...) {
            return errorJson("scan_failed");
        }
    }
    return errorJson("unknown_command");
}

#ifdef _WIN32
static bool readExactPipe(HANDLE pipe, void* buffer, DWORD count) {
    uint8_t* ptr = static_cast<uint8_t*>(buffer);
    DWORD total = 0;
    while (total < count) {
        DWORD readNow = 0;
        if (!ReadFile(pipe, ptr + total, count - total, &readNow, nullptr) || readNow == 0) {
            return false;
        }
        total += readNow;
    }
    return true;
}

static bool writeExactPipe(HANDLE pipe, const void* buffer, DWORD count) {
    const uint8_t* ptr = static_cast<const uint8_t*>(buffer);
    DWORD total = 0;
    while (total < count) {
        DWORD written = 0;
        if (!WriteFile(pipe, ptr + total, count - total, &written, nullptr) || written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

// Frame = 4-byte little-endian length + UTF-8 JSON. Serves requests until the client disconnects.
static void serveClient(HANDLE hPipe) {
    try {
        while (true) {
            uint8_t lenBytes[4] = {0, 0, 0, 0};
            if (!readExactPipe(hPipe, lenBytes, 4)) break;
            const uint32_t payloadLen = static_cast<uint32_t>(lenBytes[0]) | (static_cast<uint32_t>(lenBytes[1]) << 8) |
                                        (static_cast<uint32_t>(lenBytes[2]) << 16) | (static_cast<uint32_t>(lenBytes[3]) << 24);
            if (payloadLen == 0 || payloadLen > ipc::kMaxFrameSizeBytes) break;

            std::string req(payloadLen, '\0');
            if (!readExactPipe(hPipe, &req[0], static_cast<DWORD>(payloadLen))) break;

            const std::string resp = handleRequest(req);
            const uint32_t respLen = static_cast<uint32_t>(resp.size());
            const uint8_t respLenBytes[4] = {
                static_cast<uint8_t>(respLen & 0xFF), static_cast<uint8_t>((respLen >> 8) & 0xFF),
                static_cast<uint8_t>((respLen >> 16) & 0xFF), static_cast<uint8_t>((respLen >> 24) & 0xFF)};
            if (!writeExactPipe(hPipe, respLenBytes, 4)) break;
            if (!writeExactPipe(hPipe, resp.data(), respLen)) break;
        }
        FlushFileBuffers(hPipe);
    } catch (...) {
        // never let an exception escape a detached thread
    }
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
}

static int runNamedPipeServer() {
    constexpr int kMaxConcurrentClients = 64;
    static std::atomic<int> activeClients{0};

    std::cout << "[Kryvnix Native Engine v" << ipc::kEngineVersion << "] Listening on Named Pipe: " << ipc::kPipeName << std::endl;

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

    while (true) {
        // A fresh pipe instance per client so several clients can be served at the same time.
        HANDLE hPipe = CreateNamedPipeA(
            ipc::kPipeName,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            nullptr);

        if (hPipe == INVALID_HANDLE_VALUE) {
            std::cerr << "Failed to create named pipe. Error: " << GetLastError() << std::endl;
            return 1;
        }

        const BOOL connected = ConnectNamedPipe(hPipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (!connected) {
            CloseHandle(hPipe);
            continue;
        }

        if (activeClients.load() >= kMaxConcurrentClients) {
            DisconnectNamedPipe(hPipe);
            CloseHandle(hPipe);
            continue;
        }

        activeClients.fetch_add(1);
        try {
            std::thread([hPipe]() {
                serveClient(hPipe);
                activeClients.fetch_sub(1);
            }).detach();
        } catch (...) {
            activeClients.fetch_sub(1);
            DisconnectNamedPipe(hPipe);
            CloseHandle(hPipe);
        }
    }
    return 0;
}
#endif

} // namespace kryvnix

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "--status") {
        std::cout << kryvnix::statusJson("cli") << "\n";
        return 0;
    }

    if (argc > 2 && std::string(argv[1]) == "--scan") {
        const std::string utf8Path = kryvnix::acpToUtf8(argv[2]);
        bool valid = false;
        const fs::path p = kryvnix::pathFromUtf8(utf8Path, valid);
        kryvnix::ScanOutcome outcome;
        if (!valid) {
            outcome.error = "invalid_path_encoding";
        } else {
            try {
                outcome = kryvnix::scanFileChecked(p);
            } catch (...) {
                outcome.error = "scan_failed";
            }
        }
        std::string json = kryvnix::scanOutcomeJson(outcome);
        // include the (escaped) file path as an extra field
        if (json.size() > 1 && json.back() == '}') {
            json.pop_back();
            json += ",\"file\":\"" + kryvnix::jsonEscape(utf8Path) + "\"}";
        }
        std::cout << json << "\n";
        if (!outcome.ok) return 1;
        return outcome.result.infected ? 2 : 0;
    }

#ifdef _WIN32
    if (argc > 1 && std::string(argv[1]) == "--serve") {
        return kryvnix::runNamedPipeServer();
    }
#endif

    std::cout << "Kryvnix Antivirus Native Engine v" << kryvnix::ipc::kEngineVersion << " (C++20 / Win32 Named Pipe IPC)\n"
              << "Usage:\n"
              << "  kryvnix_engine --status        Show JSON status\n"
              << "  kryvnix_engine --scan <file>   Scan file with native SHA-256 + YARA + Entropy\n"
              << "  kryvnix_engine --serve         Start Windows Named Pipe server (\\\\.\\pipe\\KryvnixAntivirusPipe)\n"
              << "Pipe commands: ping, get_status, scan_file {\"path\":...}\n";
    return 0;
}
