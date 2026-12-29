// ABA Diagnostics - an external GUI view of one ABA alert, like ABA's
// Private diagnostics, but simpler:
//   1. Pick an alert (from the ABA alerts folder).
//   2. It reads the alert, the ABA settings/state and the PC's facts.
//   3. It adds extra facts: is the caught program still running, does its
//      file still match, its signature now, ABA's service, baits and
//      settings, and facts about this PC.
//   4. It builds two texts: a SAFE report (names, paths, users, commands,
//      secret tokens and addresses removed) and a PRIVATE preview (full).
//
// Win32 GUI, no dependencies beyond the C++ standard library and Windows.
// Run as administrator: the ABA data folder is admin-only.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <objbase.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <winsvc.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <wchar.h>

#include "json.hpp"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

// ---------------------------------------------------------------- helpers

static std::wstring u8to16(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

static bool readFileBytes(const std::wstring& path, std::string& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        return false;
    }
    out.clear();
    if (sz.QuadPart > 0) {
        if (sz.QuadPart > 64LL * 1024 * 1024) {
            CloseHandle(h);
            return false;
        }
        out.resize((size_t)sz.QuadPart);
        DWORD got = 0;
        if (!ReadFile(h, &out[0], (DWORD)out.size(), &got, nullptr)) {
            CloseHandle(h);
            out.clear();
            return false;
        }
        out.resize(got);
    }
    CloseHandle(h);
    return true;
}

static std::wstring programDataDir() {
    std::wstring dir;
    PWSTR p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &p)) && p) {
        dir = p;
        CoTaskMemFree(p);
    }
    if (dir.empty()) {
        wchar_t buf[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) dir.assign(buf, n);
    }
    if (dir.empty()) dir = L"C:\\ProgramData";
    return dir + L"\\FileAccessMonitor";
}

static std::string fileNameOf(const std::string& p) {
    size_t slash = p.find_last_of("\\/");
    return slash == std::string::npos ? p : p.substr(slash + 1);
}

static unsigned long long fileTimeToU64(const FILETIME& ft) {
    return ((unsigned long long)ft.dwHighDateTime << 32) | (unsigned long long)ft.dwLowDateTime;
}

static FILETIME u64ToFileTime(unsigned long long v) {
    FILETIME ft{};
    ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

static bool parseIsoUtc(const std::string& s, FILETIME& out) {
    if (s.size() < 19) return false;
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (sscanf(s.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) != 6) return false;
    SYSTEMTIME st{};
    st.wYear = (WORD)y;
    st.wMonth = (WORD)mo;
    st.wDay = (WORD)d;
    st.wHour = (WORD)h;
    st.wMinute = (WORD)mi;
    st.wSecond = (WORD)se;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return false;
    unsigned long long v = fileTimeToU64(ft);
    size_t tz = s.find_first_of("Z+-", 10);
    if (tz != std::string::npos && s[tz] != 'Z') {
        int sign = s[tz] == '-' ? -1 : 1;
        int oh = 0, om = 0;
        std::string rest = s.substr(tz + 1);
        bool parsed = rest.find(':') != std::string::npos ? sscanf(rest.c_str(), "%2d:%2d", &oh, &om) >= 1
                                                           : sscanf(rest.c_str(), "%2d%2d", &oh, &om) >= 1;
        if (parsed) {
            long long delta = (long long)sign * ((long long)oh * 60 + om) * 60LL * 10000000LL;
            if (v > (unsigned long long)delta) v -= (unsigned long long)delta;
        }
    }
    out = u64ToFileTime(v);
    return true;
}

static std::string formatLocal(const FILETIME& utc, bool seconds = false) {
    FILETIME ft = utc, lft{};
    if (!FileTimeToLocalFileTime(&ft, &lft)) lft = ft;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&lft, &st)) return "?";
    char buf[48];
    if (seconds)
        snprintf(buf, sizeof buf, "%04u-%02u-%02u %02u:%02u:%02u", (unsigned)st.wYear, (unsigned)st.wMonth,
                 (unsigned)st.wDay, (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    else
        snprintf(buf, sizeof buf, "%04u-%02u-%02u %02u:%02u", (unsigned)st.wYear, (unsigned)st.wMonth,
                 (unsigned)st.wDay, (unsigned)st.wHour, (unsigned)st.wMinute);
    return buf;
}

static std::string isoLocal(const std::string& iso, bool seconds = false) {
    FILETIME ft{};
    if (!parseIsoUtc(iso, ft)) return iso.empty() ? std::string("?") : iso;
    return formatLocal(ft, seconds);
}

static std::string lowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

static bool containsCI(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return false;
    return lowerAscii(hay).find(lowerAscii(needle)) != std::string::npos;
}

static std::string jstr(const mini_json::Value* o, const char* key) {
    if (!o) return std::string();
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::String ? v->string : std::string();
}

static long long jint(const mini_json::Value* o, const char* key, long long def) {
    if (!o) return def;
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::Number ? v->asInt(def) : def;
}

static bool jbool(const mini_json::Value* o, const char* key, bool def) {
    if (!o) return def;
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::Bool ? v->boolean : def;
}

static std::string hexOf(const unsigned char* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out += d[p[i] >> 4];
        out += d[p[i] & 15];
    }
    return out;
}

// ---------------------------------------------------------------- redaction

// Hides private details in free text: drive and UNC paths, web addresses,
// e-mail addresses, IP addresses, long fingerprints and tokens (hex, base64
// like), account IDs (S-1-...), wallet addresses, and the known secrets
// (user name, computer name, paths, bait names).
struct Redactor {
    bool on = true;
    std::vector<std::pair<std::string, std::string>> known; // raw -> placeholder

    void add(const std::string& raw, const std::string& placeholder) {
        if (raw.size() >= 2) known.push_back({raw, placeholder});
    }

    std::string free(const std::string& in) const {
        if (!on || in.empty()) return in;
        std::string s = in;
        // Known secrets first (longest first so paths win over names inside).
        std::vector<std::pair<std::string, std::string>> k = known;
        std::sort(k.begin(), k.end(), [](const auto& a, const auto& b) { return a.first.size() > b.first.size(); });
        for (const auto& kv : k) {
            std::string low = lowerAscii(s), needle = lowerAscii(kv.first);
            size_t pos = 0;
            while ((pos = low.find(needle, pos)) != std::string::npos) {
                s.replace(pos, kv.first.size(), kv.second);
                low = lowerAscii(s);
                pos += kv.second.size();
            }
        }
        std::string out;
        out.reserve(s.size() + 16);
        size_t i = 0;
        auto isWordChar = [](unsigned char c) { return isalnum(c) || c == '_'; };
        auto isHex = [](unsigned char c) { return isxdigit(c) != 0; };
        while (i < s.size()) {
            unsigned char c = (unsigned char)s[i];
            // Drive path X:\... or UNC \\...
            bool drive = (i + 2 < s.size() && isalpha(c) && s[i + 1] == ':' && s[i + 2] == '\\');
            bool unc = (i + 1 < s.size() && s[i] == '\\' && s[i + 1] == '\\');
            if (drive || unc) {
                size_t j = i;
                while (j < s.size() && s[j] != '\n' && s[j] != '\r' && s[j] != '"' && s[j] != '|' && s[j] != '<' && s[j] != '>')
                    ++j;
                // Keep the end of the line readable: stop at " (" or " - " or ", ".
                size_t cut = s.size();
                for (size_t p = i; p + 1 < j; ++p) {
                    if ((s[p] == ' ' && (s[p + 1] == '(' || s[p + 1] == '-')) || s[p] == ',' || s[p] == ';') {
                        cut = p;
                        break;
                    }
                }
                if (cut < j) j = cut;
                out += "[path]";
                i = j;
                continue;
            }
            // Web address.
            if (s.compare(i, 7, "http://") == 0 || s.compare(i, 8, "https://") == 0) {
                size_t j = i;
                while (j < s.size() && s[j] > ' ' && s[j] != '"' && s[j] != ')' && s[j] != '>') ++j;
                out += "[link]";
                i = j;
                continue;
            }
            // E-mail-like word.
            if (isWordChar(c) || c == '@' || c == '.' || c == '-' || c == '+') {
                size_t j = i;
                while (j < s.size() && (isWordChar((unsigned char)s[j]) || s[j] == '@' || s[j] == '.' || s[j] == '-' || s[j] == '+'))
                    ++j;
                std::string w = s.substr(i, j - i);
                bool hide = false;
                std::string ph = "[hidden]";
                if (w.find('@') != std::string::npos) {
                    hide = true;
                    ph = "[email]";
                } else if (w.compare(0, 4, "S-1-") == 0 && w.size() > 8) {
                    hide = true;
                    ph = "[account id]";
                } else if (w.compare(0, 2, "0x") == 0 && w.size() >= 18 && w.find_first_not_of("0123456789abcdefABCDEF", 2) == std::string::npos) {
                    hide = true;
                    ph = "[wallet or token]";
                } else if (w.size() >= 16 && w.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos &&
                           w.find_first_of("0123456789") != std::string::npos) {
                    hide = true;
                    ph = "[fingerprint]";
                } else if (w.size() >= 20 && w.find_first_of("0123456789") != std::string::npos &&
                           w.find_first_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string::npos) {
                    hide = true;
                    ph = "[token]";
                } else {
                    // IPv4 address (digits and dots only, 4 parts).
                    int dots = 0;
                    bool ipv4 = w.find_first_not_of("0123456789.") == std::string::npos;
                    if (ipv4) {
                        for (char ch : w) if (ch == '.') ++dots;
                        ipv4 = dots == 3;
                    }
                    if (ipv4) {
                        hide = true;
                        ph = "[address]";
                    }
                }
                out += hide ? ph : w;
                i = j;
                continue;
            }
            out += s[i++];
        }
        return out;
    }

    std::string path(const std::string& p) const { return on ? "[path]" : p; }
    std::string user(const std::string& u) const { return on ? "[user]" : u; }
    std::string pc(const std::string& n) const { return on ? "[pc]" : n; }
    std::string baitName(const std::string& n) const { return on ? "[bait]" : n; }
    std::string addr(const std::string& a) const { return on ? "[address]" : a; }
    std::string cmd(const std::string& c) const {
        if (!on || c.empty()) return c;
        // Keep the program name, hide the arguments.
        size_t sp = c.find(' ');
        std::string prog = sp == std::string::npos ? c : c.substr(0, sp);
        // Strip quotes around the program.
        if (prog.size() >= 2 && prog.front() == '"') prog = prog.substr(1, prog.size() - 2);
        return fileNameOf(prog) + " [arguments hidden]";
    }
    std::string image(const std::string& img) const { return on ? fileNameOf(img) : img; }
};

// ---------------------------------------------------------------- system facts

struct AuditPolicyInfo {
    GUID subCategory;
    ULONG info;
    GUID category;
};

static int queryFileAudit() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 2;
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, SE_SECURITY_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr);
    }
    CloseHandle(tok);
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    if (!adv) return 2;
    typedef LONG(WINAPI * PfnQuery)(GUID*, ULONG, AuditPolicyInfo**);
    typedef LONG(WINAPI * PfnFree)(AuditPolicyInfo*);
    PfnQuery q = (PfnQuery)GetProcAddress(adv, "AuditQuerySystemPolicy");
    PfnFree f = (PfnFree)GetProcAddress(adv, "AuditFree");
    if (!q) return 2;
    GUID g = {0x0CCE921D, 0x69AE, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
    AuditPolicyInfo* out = nullptr;
    if (q(&g, 1, &out) != 0 || !out) return 2;
    ULONG info = out->info;
    if (f) f(out);
    return (info & 0x1) != 0 ? 0 : 1;
}

static bool serviceRunning(bool& installed) {
    installed = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool running = false;
    SC_HANDLE svc = OpenServiceW(scm, L"FileAccessMonitor", SERVICE_QUERY_STATUS);
    if (svc) {
        installed = true;
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st)) running = st.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

static std::string osDescription() {
    typedef LONG(WINAPI * PfnRtlGetVersion)(OSVERSIONINFOW*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof vi;
    bool ok = false;
    if (ntdll) {
        PfnRtlGetVersion f = (PfnRtlGetVersion)GetProcAddress(ntdll, "RtlGetVersion");
        if (f) ok = f(&vi) == 0;
    }
    if (!ok) return "Windows (version unknown)";
    const char* name = vi.dwBuildNumber >= 22000 ? "Windows 11" : vi.dwMajorVersion >= 10 ? "Windows 10" : "Windows";
    char buf[96];
    snprintf(buf, sizeof buf, "%s (%u.%u.%u)", name, (unsigned)vi.dwMajorVersion, (unsigned)vi.dwMinorVersion,
             (unsigned)vi.dwBuildNumber);
    return buf;
}

static std::string archName() {
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
        case PROCESSOR_ARCHITECTURE_ARM64: return "ARM64";
        case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
        default: return "other";
    }
}

static bool isAdminNow() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof el;
    bool admin = GetTokenInformation(tok, TokenElevation, &el, sizeof el, &sz) && el.TokenIsElevated != 0;
    CloseHandle(tok);
    return admin;
}

static std::string sha256File(const std::wstring& path, bool& tooBig, bool& err) {
    tooBig = false;
    err = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = true;
        return std::string();
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart > 128LL * 1024 * 1024) {
        tooBig = true;
        CloseHandle(h);
        return std::string();
    }
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<unsigned char> buf(64 * 1024);
        DWORD got = 0;
        bool ok = true;
        while (ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr) && got > 0) {
            if (BCryptHashData(hash, buf.data(), got, 0) != 0) {
                ok = false;
                break;
            }
        }
        unsigned char dig[32]{};
        if (ok && BCryptFinishHash(hash, dig, sizeof dig, 0) == 0) out = hexOf(dig, sizeof dig);
        else err = true;
        BCryptDestroyHash(hash);
    } else {
        err = true;
    }
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    return out;
}

// 0 = valid signature, 1 = unsigned or not trusted, 2 = could not check.
static int signatureNow(const std::wstring& path, std::string& detail) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust(nullptr, &act, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &act, &wd);
    if (r == ERROR_SUCCESS) {
        detail = "valid signature";
        return 0;
    }
    char buf[64];
    snprintf(buf, sizeof buf, "0x%08lx", (unsigned long)r);
    unsigned long ur = (unsigned long)r;
    if (ur == 0x800B0100UL) detail = std::string("no signature in the file (") + buf + ")";
    else if (ur == 0x800B0101UL) detail = std::string("signature expired or not yet valid (") + buf + ")";
    else if (ur == 0x800B0109UL) detail = std::string("signer not trusted (") + buf + ")";
    else detail = std::string("signature not valid or not trusted (") + buf + ")";
    return 1;
}

// ---------------------------------------------------------------- environment

struct HealthRow {
    std::string name;
    bool ok = true;
    bool known = false;
    std::string detail;
};

struct Env {
    bool cfgOk = false, stateOk = false, pubOk = false;
    std::string version;
    std::string installedAt;
    bool instantFreeze = false, stallWatch = false, autoUpdate = false;
    std::string channel = "stable";
    std::string userName, userSid;
    std::string heartbeatIso;
    bool serviceRunning = false, serviceInstalled = false;
    int audit = 2;
    int baitsActive = 0, baitsHealthy = 0, baitsArmed = -1;
    int alertsTotal = -1, alertsOpen = -1;
    int frozen = 0, blocked = 0;
    bool isolated = false;
    std::string isolatedSince;
    std::vector<HealthRow> health;
    // PC
    std::string os, arch, pcName, pcUser;
    bool admin = false;
    unsigned long long uptimeSec = 0, totalMemMB = 0;
    int cpus = 0;
};

static std::string u16to8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::string userNameNow() {
    wchar_t buf[256];
    DWORD n = 256;
    if (GetUserNameW(buf, &n)) return u16to8(std::wstring(buf));
    return std::string();
}

static std::string pcNameNow() {
    wchar_t buf[256];
    DWORD n = 256;
    if (GetComputerNameW(buf, &n)) return u16to8(std::wstring(buf));
    return std::string();
}

static void gatherEnv(Env& e) {
    e = Env();
    std::wstring dataDir = programDataDir();
    std::string cfgText, stateText, pubText;
    mini_json::Value cfg, state, pub;
    e.cfgOk = readFileBytes(dataDir + L"\\config.json", cfgText) && mini_json::parse(cfgText, cfg, nullptr);
    e.stateOk = readFileBytes(dataDir + L"\\state.json", stateText) && mini_json::parse(stateText, state, nullptr);
    e.pubOk = readFileBytes(dataDir + L"\\public\\status.json", pubText) && mini_json::parse(pubText, pub, nullptr);

    if (e.cfgOk) {
        e.installedAt = jstr(&cfg, "installedAt");
        e.instantFreeze = jbool(&cfg, "instantFreeze", false);
        e.stallWatch = jbool(&cfg, "stallWatch", false);
        e.autoUpdate = jbool(&cfg, "autoUpdate", false);
        e.channel = jstr(&cfg, "updateChannel");
        if (e.channel.empty()) e.channel = "stable";
        const mini_json::Value* user = cfg.find("user");
        e.userName = jstr(user, "name");
        e.userSid = jstr(user, "sid");
    }
    if (e.stateOk) {
        e.heartbeatIso = jstr(&state, "heartbeat");
        e.version = jstr(&state, "serviceVersion");
        const mini_json::Value* health = state.find("health");
        if (health && health->type == mini_json::Value::Type::Array) {
            for (const auto& h : health->array) {
                if (h.type != mini_json::Value::Type::Object) continue;
                HealthRow r;
                r.name = jstr(&h, "name");
                r.ok = jbool(&h, "ok", true);
                r.known = jbool(&h, "known", false);
                r.detail = jstr(&h, "detail");
                e.health.push_back(r);
            }
        }
        const mini_json::Value* baits = state.find("baits");
        if (baits && baits->type == mini_json::Value::Type::Object) {
            for (const auto& kv : baits->object) {
                const mini_json::Value& b = kv.second;
                if (b.type != mini_json::Value::Type::Object) continue;
                if (jstr(&b, "status") == "retired") continue;
                ++e.baitsActive;
                if (jstr(&b, "status") == "ok") ++e.baitsHealthy;
            }
        }
        const mini_json::Value* frozen = state.find("frozen");
        if (frozen && frozen->type == mini_json::Value::Type::Array) e.frozen = (int)frozen->array.size();
        const mini_json::Value* blocked = state.find("blocked");
        if (blocked && blocked->type == mini_json::Value::Type::Array) e.blocked = (int)blocked->array.size();
        const mini_json::Value* iso = state.find("isolation");
        if (iso && iso->type == mini_json::Value::Type::Object) {
            e.isolated = true;
            e.isolatedSince = jstr(iso, "since");
        }
    }
    if (e.pubOk) {
        if (e.version.empty()) e.version = jstr(&pub, "version");
        e.alertsTotal = (int)jint(&pub, "alerts", 0);
        e.alertsOpen = (int)jint(&pub, "openAlerts", 0);
        const mini_json::Value* a = pub.find("baitsArmed");
        if (a && a->type == mini_json::Value::Type::Number) e.baitsArmed = (int)a->asInt(0);
    }
    if (e.version.empty() && e.pubOk) e.version = jstr(&pub, "version");
    e.serviceRunning = serviceRunning(e.serviceInstalled);
    e.audit = queryFileAudit();

    e.os = osDescription();
    e.arch = archName();
    e.pcName = pcNameNow();
    e.pcUser = userNameNow();
    e.admin = isAdminNow();
    e.uptimeSec = GetTickCount64() / 1000ULL;
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof ms;
    if (GlobalMemoryStatusEx(&ms)) e.totalMemMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    e.cpus = (int)si.dwNumberOfProcessors;
}

// ---------------------------------------------------------------- live check

struct LiveCheck {
    bool hasProcess = false;
    bool pidChecked = false;
    bool stillRunning = false;
    std::string runText = "no process in this alert";
    bool imageExists = false;
    unsigned long long imageSize = 0;
    std::string shaNow;
    bool shaMatch = false;
    bool shaTooBig = false, shaErr = false;
    int sigNow = 2;
    std::string sigDetail = "not checked";
};

static void gatherLive(const mini_json::Value& alert, const std::string& imagePath, const std::string& createTime,
                       const std::string& shaInAlert, LiveCheck& live) {
    live = LiveCheck();
    const mini_json::Value* proc = alert.find("process");
    if (!proc || proc->type != mini_json::Value::Type::Object) return;
    live.hasProcess = true;
    long long pid = jint(proc, "pid", 0);
    live.pidChecked = true;
    if (pid > 0) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
        if (!h) {
            live.stillRunning = false;
            live.runText = "not running now (the process is gone)";
        } else {
            FILETIME cft{}, eft{}, kft{}, uft{};
            bool same = true;
            if (GetProcessTimes(h, &cft, &eft, &kft, &uft)) {
                unsigned long long created = fileTimeToU64(cft);
                if (!createTime.empty()) {
                    unsigned long long want = strtoull(createTime.c_str(), nullptr, 10);
                    if (want != 0 && want != created) same = false;
                }
            }
            DWORD code = 0;
            bool exited = GetExitCodeProcess(h, &code) && code != STILL_ACTIVE;
            CloseHandle(h);
            if (!same) {
                live.stillRunning = false;
                live.runText = "not the same process: its process ID now belongs to another program";
            } else if (exited) {
                live.stillRunning = false;
                live.runText = "not running now (it has exited)";
            } else {
                live.stillRunning = true;
                live.runText = "STILL RUNNING now (same process start time)";
            }
        }
    } else {
        live.runText = "PID unknown (it had already exited when ABA saw it)";
    }

    if (!imagePath.empty()) {
        std::wstring w = u8to16(imagePath);
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(w.c_str(), GetFileExInfoStandard, &fad)) {
            live.imageExists = true;
            live.imageSize = ((unsigned long long)fad.nFileSizeHigh << 32) | (unsigned long long)fad.nFileSizeLow;
            live.shaNow = sha256File(w, live.shaTooBig, live.shaErr);
            if (!live.shaNow.empty() && !shaInAlert.empty())
                live.shaMatch = lowerAscii(live.shaNow) == lowerAscii(shaInAlert);
            live.sigNow = signatureNow(w, live.sigDetail);
        } else {
            live.imageExists = false;
            live.sigNow = 2;
            live.sigDetail = "file not found (deleted or moved)";
        }
    } else {
        live.sigDetail = "no program file named in the alert";
    }
}

// ---------------------------------------------------------------- alert list

struct AlertEntry {
    std::string file;
    std::string timeIso;
    std::string title;
    std::string image;
    bool test = false;
    long long mtime = 0;
};

static std::vector<AlertEntry> listAlerts() {
    std::vector<AlertEntry> out;
    std::wstring dir = programDataDir() + L"\\alerts";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.json").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    struct Raw { std::wstring path; long long mtime; };
    std::vector<Raw> raws;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        long long mt = ((long long)fd.ftLastWriteTime.dwHighDateTime << 32) | (unsigned long long)fd.ftLastWriteTime.dwLowDateTime;
        raws.push_back({dir + L"\\" + fd.cFileName, mt});
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(raws.begin(), raws.end(), [](const Raw& a, const Raw& b) { return a.mtime > b.mtime; });
    if (raws.size() > 40) raws.resize(40);
    for (const Raw& r : raws) {
        std::string text;
        if (!readFileBytes(r.path, text)) continue;
        mini_json::Value v;
        if (!mini_json::parse(text, v, nullptr)) continue;
        AlertEntry e;
        e.file = u16to8(r.path);
        e.timeIso = jstr(&v, "time");
        e.title = jstr(&v, "title");
        e.test = jbool(&v, "test", false);
        const mini_json::Value* proc = v.find("process");
        e.image = jstr(proc, "image");
        e.mtime = r.mtime;
        out.push_back(e);
    }
    return out;
}

// ---------------------------------------------------------------- cards / text

struct Card {
    std::string title;
    std::vector<std::string> lines;
};

static void addCard(std::vector<Card>& cards, const std::string& title, const std::vector<std::string>& lines) {
    Card c;
    c.title = title;
    c.lines = lines;
    cards.push_back(c);
}

static std::string fmtMS(long long ms) { return std::to_string(ms) + " ms"; }

// Builds the cards shown in the GUI tabs (all text already redacted).
static void buildCards(const mini_json::Value& a, const Env& env, const LiveCheck& live, std::vector<Card>& summary,
                       std::vector<Card>& did) {
    summary.clear();
    did.clear();

    // Known secrets the redactor should always remove from free text.
    Redactor red;
    red.on = true;
    if (!env.userName.empty()) red.add(env.userName, "[user]");
    if (!env.userSid.empty()) red.add(env.userSid, "[account id]");
    if (!env.pcName.empty()) red.add(env.pcName, "[pc]");
    if (!env.pcUser.empty()) red.add(env.pcUser, "[user]");
    const mini_json::Value* proc = a.find("process");
    std::string image = jstr(proc, "image");
    std::string dir = jstr(proc, "dir");
    std::string puser = jstr(proc, "user");
    if (!image.empty()) red.add(image, "[path]");
    if (!dir.empty()) red.add(dir, "[path]");
    if (!puser.empty()) red.add(puser, "[user]");

    // ---- Alert card
    {
        std::string timeIso = jstr(&a, "time");
        std::vector<std::string> l;
        l.push_back("Title: " + red.free(jstr(&a, "title")));
        l.push_back("Time: " + isoLocal(timeIso, true));
        l.push_back("Kind: " + jstr(&a, "kind") + "    Tier: " + jstr(&a, "tier") +
                    (jbool(&a, "test", false) ? "    This was a TEST" : "    This was a REAL alert"));
        std::string status = jstr(&a, "status");
        if (!status.empty()) l.push_back("Status: " + status);
        long long lat = jint(&a, "latencyMs", 0), del = jint(&a, "deliveryMs", 0);
        if (lat || del) l.push_back("Response time: " + fmtMS(lat) + " after the read, received after " + fmtMS(del));
        l.push_back(std::string("Caught at the open (instant freeze): ") + (jbool(&a, "instant", false) ? "yes" : "no"));
        const mini_json::Value* baits = a.find("baits");
        if (baits && baits->type == mini_json::Value::Type::Array) {
            int n = 0;
            for (const auto& b : baits->array) {
                if (b.type != mini_json::Value::Type::Object) continue;
                ++n;
                std::string bp = jstr(&b, "path");
                if (!bp.empty()) red.add(bp, "[path]");
                std::string bn = jstr(&b, "name");
                if (!bn.empty()) red.add(bn, "[bait]");
                l.push_back("Bait hit " + std::to_string(n) + ": " + red.baitName(jstr(&b, "name")) + " (" +
                            jstr(&b, "access") + ") at " + isoLocal(jstr(&b, "time"), true) + "  " +
                            red.path(jstr(&b, "path")));
            }
        }
        std::string summ = jstr(&a, "summary");
        if (!summ.empty()) l.push_back("Summary: " + red.free(summ));
        const mini_json::Value* verdict = a.find("verdict");
        const mini_json::Value* reasons = verdict ? verdict->find("reasons") : nullptr;
        if (reasons && reasons->type == mini_json::Value::Type::Array && !reasons->array.empty()) {
            for (const auto& r : reasons->array) {
                if (r.type == mini_json::Value::Type::String && !r.string.empty())
                    l.push_back("Reason: " + red.free(r.string));
            }
        }
        addCard(summary, "Alert", l);
    }

    // ---- Program (the malware) card
    std::string sha = jstr(proc, "sha256");
    std::string cmd = jstr(proc, "commandLine");
    {
        std::vector<std::string> l;
        if (!proc) {
            l.push_back("No program was caught with this alert.");
        } else {
            l.push_back("Program: " + red.image(image));
            long long pid = jint(proc, "pid", 0);
            char buf[128];
            snprintf(buf, sizeof buf, "Process ID: %lld    Exited when recorded: %s", pid, jbool(proc, "exited", false) ? "yes" : "no");
            l.push_back(buf);
            long long ctv = jint(proc, "createTime", 0);
            if (ctv > 0) {
                FILETIME ft = u64ToFileTime((unsigned long long)ctv);
                l.push_back("Process started: " + formatLocal(ft, true));
            }
            if (!cmd.empty()) l.push_back("Command: " + red.cmd(cmd));
            if (!dir.empty()) l.push_back("Folder: " + red.path(dir));
            if (!puser.empty()) l.push_back("Run as user: " + red.user(puser));
            if (!sha.empty()) l.push_back("Fingerprint (SHA-256): " + sha);
            std::string starter = jstr(proc, "starter");
            if (!starter.empty()) l.push_back("Started by: " + red.free(starter));
            const mini_json::Value* sig = proc->find("signature");
            if (sig && sig->type == mini_json::Value::Type::Object) {
                bool signedFlag = jbool(sig, "signed", false), valid = jbool(sig, "valid", false);
                std::string signer = jstr(sig, "signer");
                std::string st = valid ? "valid signature" + (signer.empty() ? std::string() : " (" + signer + ")")
                                       : signedFlag ? "signature present but NOT valid" : "not signed";
                l.push_back("Signature when recorded: " + red.free(st));
            }
            const mini_json::Value* hosted = proc->find("hosted");
            if (hosted && hosted->type == mini_json::Value::Type::Object) {
                std::string hk = jstr(hosted, "kind"), hp = jstr(hosted, "path"), he = jstr(hosted, "entry");
                l.push_back("Hosted payload: " + hk + " " + red.path(hp) + (he.empty() ? "" : " entry " + red.free(he)));
            }
            const mini_json::Value* parents = proc->find("parents");
            if (parents && parents->type == mini_json::Value::Type::Array) {
                int n = 0;
                for (const auto& p : parents->array) {
                    if (p.type != mini_json::Value::Type::Object) continue;
                    ++n;
                    l.push_back("Parent " + std::to_string(n) + ": " + red.image(jstr(&p, "image")) + " (PID " +
                                std::to_string(jint(&p, "pid", 0)) + ")");
                }
            }
            const mini_json::Value* conns = proc->find("connections");
            if (conns && conns->type == mini_json::Value::Type::Array && !conns->array.empty()) {
                int n = 0;
                for (const auto& c : conns->array) {
                    if (c.type != mini_json::Value::Type::Object) continue;
                    if (++n > 8) break;
                    l.push_back("Connection: " + jstr(&c, "proto") + " " + red.addr(jstr(&c, "remote")) + " state " +
                                jstr(&c, "state"));
                }
            }
            const mini_json::Value* mods = proc->find("modules");
            if (mods && mods->type == mini_json::Value::Type::Array && !mods->array.empty()) {
                int n = (int)mods->array.size();
                l.push_back("Extra loaded modules (DLLs): " + std::to_string(n) + " listed");
            }
            const mini_json::Value* origin = proc->find("origin");
            if (origin && origin->type == mini_json::Value::Type::Object) {
                std::string url = jstr(origin, "url");
                if (!url.empty()) l.push_back("Downloaded from: " + red.free(url));
            }
        }
        addCard(summary, "Program (the malware)", l);
    }

    // ---- Live check card
    {
        std::vector<std::string> l;
        if (!live.hasProcess) {
            l.push_back("This alert names no program.");
        } else {
            l.push_back("Now: " + live.runText);
            if (live.imageExists) {
                l.push_back("Its file still exists. Size: " + std::to_string(live.imageSize) + " bytes");
                if (live.shaTooBig) l.push_back("Fingerprint now: file too big to hash here");
                else if (live.shaErr) l.push_back("Fingerprint now: could not read the file");
                else if (!live.shaNow.empty())
                    l.push_back("Fingerprint now: " + live.shaNow + (live.shaMatch ? "  (MATCHES the alert)" : "  (DIFFERS from the alert)"));
                l.push_back("Signature now: " + red.free(live.sigDetail));
            } else if (!image.empty()) {
                l.push_back("Its file is not there now (deleted or moved).");
            }
            if (!cmd.empty()) l.push_back("Arguments are hidden in this view; see the Private tab.");
        }
        addCard(summary, "Live check of the program", l);
    }

    // ---- ABA card
    {
        std::vector<std::string> l;
        l.push_back("ABA version: " + (env.version.empty() ? std::string("unknown") : env.version));
        if (env.serviceInstalled)
            l.push_back(std::string("Protection service: ") + (env.serviceRunning ? "running" : "STOPPED"));
        else
            l.push_back("Protection service: not installed");
        if (!env.heartbeatIso.empty()) {
            FILETIME ft{};
            if (parseIsoUtc(env.heartbeatIso, ft)) {
                FILETIME now{};
                GetSystemTimeAsFileTime(&now);
                long long age = ((long long)fileTimeToU64(now) - (long long)fileTimeToU64(ft)) / 10000000LL;
                l.push_back("Last heartbeat: " + formatLocal(ft, true) + " (" + std::to_string(age) + " s ago)");
            }
        }
        l.push_back(std::string("File auditing: ") + (env.audit == 0 ? "on" : env.audit == 1 ? "OFF" : "could not ask"));
        if (env.cfgOk || env.pubOk) {
            std::string b = "Baits: " + std::to_string(env.baitsActive) + " active, " + std::to_string(env.baitsHealthy) + " healthy";
            if (env.baitsArmed >= 0) b += ", " + std::to_string(env.baitsArmed) + " watched now";
            l.push_back(b);
        }
        if (env.alertsTotal >= 0)
            l.push_back("Alerts in history: " + std::to_string(env.alertsTotal) + ", open: " + std::to_string(env.alertsOpen));
        l.push_back("Frozen now: " + std::to_string(env.frozen) + ", blocked programs: " + std::to_string(env.blocked) +
                    (env.isolated ? ", network ISOLATED" : ", network not isolated"));
        l.push_back(std::string("Instant freeze: ") + (env.instantFreeze ? "on" : "off") + "    Stall watch: " +
                    (env.stallWatch ? "on" : "off") + "    Update channel: " + env.channel);
        for (const HealthRow& h : env.health) {
            if (h.name == "File auditing") continue;
            l.push_back("Health - " + red.free(h.name) + ": " + (h.ok ? "OK" : h.known ? "known" : "needs attention"));
        }
        addCard(summary, "ABA (protection state)", l);
    }

    // ---- PC card
    {
        std::vector<std::string> l;
        l.push_back("System: " + env.os + "  " + env.arch);
        l.push_back("Computer name: " + red.pc(env.pcName) + "    User: " + red.user(env.pcUser));
        l.push_back(std::string("Running as administrator: ") + (env.admin ? "yes" : "no"));
        unsigned long long h = env.uptimeSec / 3600, m = (env.uptimeSec % 3600) / 60;
        l.push_back("Uptime: " + std::to_string(h) + " h " + std::to_string(m) + " min");
        l.push_back("Memory: " + std::to_string(env.totalMemMB / 1024) + " GB    CPUs: " + std::to_string(env.cpus));
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        l.push_back("Local time now: " + formatLocal(now, true));
        addCard(summary, "This PC", l);
    }

    // ---- What it did cards
    const mini_json::Value* f = a.find("autopsy");
    if (f && f->type == mini_json::Value::Type::Object) {
        {
            std::vector<std::string> l;
            std::string headline = jstr(f, "headline"), answer = jstr(f, "answer");
            if (!headline.empty()) l.push_back(red.free(headline));
            if (!answer.empty()) l.push_back("Answer: " + red.free(answer));
            const mini_json::Value* sum = f->find("summary");
            if (sum && sum->type == mini_json::Value::Type::Array)
                for (const auto& s : sum->array)
                    if (s.type == mini_json::Value::Type::String && !s.string.empty()) l.push_back(red.free(s.string));
            if (l.empty()) l.push_back("ABA saved no summary for this alert.");
            addCard(did, "What the check found", l);
        }
        {
            std::vector<std::string> l;
            std::string ps = jstr(f, "processStart"), ba = jstr(f, "baitAt");
            if (!ps.empty()) l.push_back("Its first process started: " + isoLocal(ps, true));
            if (!ba.empty()) l.push_back("It opened the bait at: " + isoLocal(ba, true));
            const mini_json::Value* reads = f->find("reads");
            if (reads && reads->type == mini_json::Value::Type::Array) {
                for (const auto& r : reads->array) {
                    if (r.type != mini_json::Value::Type::Object) continue;
                    std::string p = jstr(&r, "path");
                    if (!p.empty()) red.add(p, "[path]");
                    l.push_back("Read a real store: " + red.free(jstr(&r, "name")) + " (" + jstr(&r, "kind") + ") at " +
                                isoLocal(jstr(&r, "at"), true) + "  " + red.path(p));
                }
            }
            const mini_json::Value* staged = f->find("staged");
            if (staged && staged->type == mini_json::Value::Type::Array) {
                for (const auto& s : staged->array) {
                    if (s.type != mini_json::Value::Type::Object) continue;
                    std::string p = jstr(&s, "path");
                    if (!p.empty()) red.add(p, "[path]");
                    l.push_back("Staged file: " + red.path(p) + " (" + std::to_string(jint(&s, "size", 0)) + " bytes" +
                                (jbool(&s, "heldOpen", false) ? ", held open" : "") + ")");
                }
            }
            const mini_json::Value* open = f->find("openFiles");
            if (open && open->type == mini_json::Value::Type::Array) {
                for (const auto& o : open->array) {
                    if (o.type != mini_json::Value::Type::Object) continue;
                    std::string p = jstr(&o, "path");
                    if (!p.empty()) red.add(p, "[path]");
                    l.push_back("Had open: " + red.path(p) + " " + red.free(jstr(&o, "what")));
                }
            }
            const mini_json::Value* sends = f->find("sends");
            if (sends && sends->type == mini_json::Value::Type::Array) {
                for (const auto& s : sends->array) {
                    if (s.type != mini_json::Value::Type::Object) continue;
                    l.push_back("Sent data to: " + red.addr(jstr(&s, "to")) + " (" + std::to_string(jint(&s, "bytes", 0)) +
                                " bytes" + (jbool(&s, "after", false) ? ", after it opened your data" : "") + ")");
                }
            }
            if (jint(f, "keptSendingMs", 0) > 0)
                l.push_back("Kept sending after the freeze: " + fmtMS(jint(f, "keptSendingMs", 0)));
            const mini_json::Value* addrs = f->find("addresses");
            if (addrs && addrs->type == mini_json::Value::Type::Array) {
                for (const auto& ad : addrs->array) {
                    if (ad.type != mini_json::Value::Type::Object) continue;
                    l.push_back("Address found: " + jstr(&ad, "kind") + " " + red.free(jstr(&ad, "value")) + " (" +
                                jstr(&ad, "where") + ")");
                }
            }
            std::string sent = jstr(f, "sent");
            if (!sent.empty()) l.push_back("Anything sent before the freeze: " + red.free(sent));
            if (l.empty()) l.push_back("ABA has no timeline details for this alert.");
            addCard(did, "Timeline and network", l);
        }
        {
            std::vector<std::string> l;
            auto addList = [&](const char* key, const std::string& label) {
                const mini_json::Value* arr = f->find(key);
                if (!arr || arr->type != mini_json::Value::Type::Array) return;
                for (const auto& s : arr->array)
                    if (s.type == mini_json::Value::Type::String && !s.string.empty())
                        l.push_back(label + red.free(s.string));
            };
            addList("leads", "Lead: ");
            addList("unsure", "Can't tell: ");
            addList("left", "Left behind: ");
            addList("notes", "Note: ");
            addList("steps", "What to do: ");
            if (l.empty()) l.push_back("Nothing else was noted.");
            addCard(did, "Leads, notes and what to do", l);
        }
    } else {
        addCard(did, "Timeline and network", {"ABA has not saved a check for this alert (is the service running?)."});
    }

    // ---- What ABA did card
    {
        std::vector<std::string> l;
        const mini_json::Value* acts = a.find("actions");
        if (acts && acts->type == mini_json::Value::Type::Array) {
            for (const auto& act : acts->array) {
                if (act.type != mini_json::Value::Type::Object) continue;
                std::string an = jstr(&act, "action");
                bool ok = jbool(&act, "ok", false);
                std::string det = jstr(&act, "detail");
                l.push_back("Action " + an + ": " + (ok ? "done" : "failed") + (det.empty() ? "" : " - " + red.free(det)));
            }
        }
        if (l.empty()) l.push_back("No actions recorded.");
        addCard(did, "What ABA did", l);
    }
}

// Builds the two text reports: safe (redacted) and private (full).
static std::string buildReport(const mini_json::Value& a, const Env& env, const LiveCheck& live, bool redact,
                               const std::vector<Card>& safeCards, const std::string& generated) {
    Redactor red;
    red.on = redact;
    if (!env.userName.empty()) red.add(env.userName, "[user]");
    if (!env.userSid.empty()) red.add(env.userSid, "[account id]");
    if (!env.pcName.empty()) red.add(env.pcName, "[pc]");
    if (!env.pcUser.empty()) red.add(env.pcUser, "[user]");
    const mini_json::Value* proc = a.find("process");
    for (const char* k : {"image", "dir", "user", "starter", "opener"}) {
        std::string v = jstr(proc, k);
        if (!v.empty()) red.add(v, k == std::string("user") ? "[user]" : "[path]");
    }
    const mini_json::Value* baits = a.find("baits");
    if (baits && baits->type == mini_json::Value::Type::Array) {
        for (const auto& b : baits->array) {
            if (b.type != mini_json::Value::Type::Object) continue;
            std::string bp = jstr(&b, "path"), bn = jstr(&b, "name"), ba = jstr(&b, "account");
            if (!bp.empty()) red.add(bp, "[path]");
            if (!bn.empty()) red.add(bn, "[bait]");
            if (!ba.empty()) red.add(ba, "[user]");
            red.add(jstr(&b, "accountId"), "[account id]");
        }
    }
    const mini_json::Value* f = a.find("autopsy");
    if (f && f->type == mini_json::Value::Type::Object) {
        const mini_json::Value* arrs[] = {f->find("reads"), f->find("staged"), f->find("openFiles"), f->find("sends"),
                                         f->find("watched"), f->find("addresses"), f->find("left")};
        for (const mini_json::Value* arr : arrs) {
            if (!arr || arr->type != mini_json::Value::Type::Array) continue;
            for (const auto& e : arr->array) {
                if (e.type != mini_json::Value::Type::Object) continue;
                for (const char* k : {"path", "name", "to", "value", "image"}) {
                    std::string v = jstr(&e, k);
                    if (v.empty()) continue;
                    if (k == std::string("to") || k == std::string("value")) red.add(v, "[address]");
                    else if (k == std::string("name")) red.add(v, "[name]");
                    else red.add(v, "[path]");
                }
            }
        }
        std::string ev = jstr(f, "evidence");
        if (!ev.empty()) red.add(ev, "[path]");
    }

    std::string out;
    auto line = [&out](const std::string& s) {
        out += s;
        out += "\r\n";
    };
    line(std::string("ABA alert diagnostics - ") + (redact ? "SAFE REPORT (private details removed)" : "PRIVATE PREVIEW (do not post publicly)"));
    line("Generated: " + generated);
    if (redact)
        line("Removed: user names, computer name, account IDs, file paths, command arguments, web links, addresses, fingerprints, tokens.");
    line("");

    line("== ALERT ==");
    line("ID: " + jstr(&a, "id"));
    line("Title: " + red.free(jstr(&a, "title")));
    line("Time: " + isoLocal(jstr(&a, "time"), true));
    line("Kind: " + jstr(&a, "kind") + "   Tier: " + jstr(&a, "tier") + "   Test: " + (jbool(&a, "test", false) ? "yes" : "no") +
         "   Status: " + jstr(&a, "status"));
    line("Latency: " + std::to_string(jint(&a, "latencyMs", 0)) + " ms   Delivery: " + std::to_string(jint(&a, "deliveryMs", 0)) +
         " ms   Instant freeze: " + (jbool(&a, "instant", false) ? "yes" : "no"));
    {
        std::string sm = jstr(&a, "summary");
        if (!sm.empty()) line("Summary: " + red.free(sm));
    }
    if (baits && baits->type == mini_json::Value::Type::Array) {
        for (const auto& b : baits->array) {
            if (b.type != mini_json::Value::Type::Object) continue;
            line("Bait hit: " + (redact ? "[bait]" : jstr(&b, "name")) + "  access " + jstr(&b, "access") + "  at " +
                 isoLocal(jstr(&b, "time"), true) + "  " + red.path(jstr(&b, "path")));
        }
    }
    if (proc && proc->type == mini_json::Value::Type::Object) {
        std::string img = jstr(proc, "image");
        if (!img.empty()) red.add(img, "[path]");
        std::string d = jstr(proc, "dir");
        if (!d.empty()) red.add(d, "[path]");
        std::string u = jstr(proc, "user");
        if (!u.empty()) red.add(u, "[user]");
    }
    const mini_json::Value* verdict = a.find("verdict");
    const mini_json::Value* reasons = verdict ? verdict->find("reasons") : nullptr;
    if (reasons && reasons->type == mini_json::Value::Type::Array && !reasons->array.empty()) {
        for (const auto& r : reasons->array)
            if (r.type == mini_json::Value::Type::String && !r.string.empty()) line("Reason: " + red.free(r.string));
    }
    line("");

    line("== WHAT IT DID ==");
    if (f && f->type == mini_json::Value::Type::Object) {
        auto list = [&](const char* key, const char* label) {
            const mini_json::Value* arr = f->find(key);
            if (!arr || arr->type != mini_json::Value::Type::Array) return;
            for (const auto& s : arr->array)
                if (s.type == mini_json::Value::Type::String && !s.string.empty()) line(std::string(label) + red.free(s.string));
        };
        std::string hl = jstr(f, "headline"), ans = jstr(f, "answer");
        if (!hl.empty()) line("Headline: " + red.free(hl));
        if (!ans.empty()) line("Answer: " + red.free(ans));
        list("summary", "");
        std::string ps = jstr(f, "processStart"), ba = jstr(f, "baitAt");
        if (!ps.empty()) line("Process started: " + isoLocal(ps, true));
        if (!ba.empty()) line("Bait read: " + isoLocal(ba, true));
        const mini_json::Value* reads = f->find("reads");
        if (reads && reads->type == mini_json::Value::Type::Array)
            for (const auto& r : reads->array) {
                if (r.type != mini_json::Value::Type::Object) continue;
                line("Store read: " + red.free(jstr(&r, "name")) + " (" + jstr(&r, "kind") + ") at " +
                     isoLocal(jstr(&r, "at"), true) + "  " + red.path(jstr(&r, "path")));
            }
        const mini_json::Value* staged = f->find("staged");
        if (staged && staged->type == mini_json::Value::Type::Array)
            for (const auto& s : staged->array) {
                if (s.type != mini_json::Value::Type::Object) continue;
                line("Staged: " + red.path(jstr(&s, "path")) + "  " + std::to_string(jint(&s, "size", 0)) + " bytes" +
                     (jbool(&s, "heldOpen", false) ? " (held open)" : ""));
            }
        const mini_json::Value* open = f->find("openFiles");
        if (open && open->type == mini_json::Value::Type::Array)
            for (const auto& o : open->array) {
                if (o.type != mini_json::Value::Type::Object) continue;
                line("Open file: " + red.path(jstr(&o, "path")) + "  " + red.free(jstr(&o, "what")));
            }
        const mini_json::Value* sends = f->find("sends");
        if (sends && sends->type == mini_json::Value::Type::Array)
            for (const auto& s : sends->array) {
                if (s.type != mini_json::Value::Type::Object) continue;
                line("Sent: " + red.addr(jstr(&s, "to")) + "  " + std::to_string(jint(&s, "bytes", 0)) + " bytes" +
                     (jbool(&s, "after", false) ? " after data read" : "") + "  first " + isoLocal(jstr(&s, "first"), true));
            }
        const mini_json::Value* addrs = f->find("addresses");
        if (addrs && addrs->type == mini_json::Value::Type::Array)
            for (const auto& ad : addrs->array) {
                if (ad.type != mini_json::Value::Type::Object) continue;
                line("Address: " + jstr(&ad, "kind") + " " + red.free(jstr(&ad, "value")) + " (" + jstr(&ad, "where") + ")");
            }
        if (jint(f, "keptSendingMs", 0) > 0)
            line("Kept sending after freeze: " + std::to_string(jint(f, "keptSendingMs", 0)) + " ms");
        std::string sent = jstr(f, "sent");
        if (!sent.empty()) line("Sent before freeze: " + red.free(sent));
        std::string ev = jstr(f, "evidence");
        if (!ev.empty()) line("Evidence folder: " + red.path(ev));
        list("leads", "Lead: ");
        list("unsure", "Can't tell: ");
        list("left", "Left behind: ");
        list("notes", "Note: ");
        list("steps", "What to do: ");
    } else {
        line("ABA saved no check for this alert.");
    }
    line("");

    line("== ABA ACTIONS ==");
    {
        const mini_json::Value* acts = a.find("actions");
        if (acts && acts->type == mini_json::Value::Type::Array) {
            for (const auto& act : acts->array) {
                if (act.type != mini_json::Value::Type::Object) continue;
                line("Action " + jstr(&act, "action") + ": " + (jbool(&act, "ok", false) ? "done" : "failed") +
                     (jstr(&act, "detail").empty() ? "" : " - " + red.free(jstr(&act, "detail"))));
            }
        }
    }
    line("");

    line("== THE PROGRAM (MALWARE) ==");
    if (proc && proc->type == mini_json::Value::Type::Object) {
        std::string img = jstr(proc, "image");
        line("Image: " + red.image(img));
        line("Image path: " + red.path(img));
        line("PID: " + std::to_string(jint(proc, "pid", 0)) + "   CreateTime: " + std::to_string(jint(proc, "createTime", 0)) +
             "   Exited: " + (jbool(proc, "exited", false) ? "yes" : "no"));
        std::string c = jstr(proc, "commandLine");
        if (!c.empty()) line("Command line: " + red.cmd(c));
        line("Folder: " + red.path(jstr(proc, "dir")));
        line("User: " + red.user(jstr(proc, "user")));
        line("SHA-256 (alert): " + red.free(jstr(proc, "sha256")));
        if (!jstr(proc, "starter").empty()) line("Starter: " + red.free(jstr(proc, "starter")));
        const mini_json::Value* sig = proc->find("signature");
        if (sig && sig->type == mini_json::Value::Type::Object) {
            line("Signature (alert): signed=" + std::string(jbool(sig, "signed", false) ? "yes" : "no") +
                 " valid=" + std::string(jbool(sig, "valid", false) ? "yes" : "no") + " signer=" + red.free(jstr(sig, "signer")) +
                 (jstr(sig, "error").empty() ? "" : " error=" + red.free(jstr(sig, "error"))));
        }
        const mini_json::Value* hosted = proc->find("hosted");
        if (hosted && hosted->type == mini_json::Value::Type::Object)
            line("Hosted: " + jstr(hosted, "kind") + " " + red.path(jstr(hosted, "path")) + " " + red.free(jstr(hosted, "entry")));
        const mini_json::Value* parents = proc->find("parents");
        if (parents && parents->type == mini_json::Value::Type::Array)
            for (const auto& p : parents->array) {
                if (p.type != mini_json::Value::Type::Object) continue;
                line("Parent: " + red.image(jstr(&p, "image")) + " PID " + std::to_string(jint(&p, "pid", 0)) + " " +
                     red.path(jstr(&p, "image")));
            }
        const mini_json::Value* conns = proc->find("connections");
        if (conns && conns->type == mini_json::Value::Type::Array)
            for (const auto& cn : conns->array) {
                if (cn.type != mini_json::Value::Type::Object) continue;
                line("Connection: " + jstr(&cn, "proto") + " " + red.addr(jstr(&cn, "local")) + " -> " +
                     red.addr(jstr(&cn, "remote")) + " " + jstr(&cn, "state"));
            }
        const mini_json::Value* mods = proc->find("modules");
        if (mods && mods->type == mini_json::Value::Type::Array)
            for (const auto& m : mods->array) {
                if (m.type != mini_json::Value::Type::Object) continue;
                line("Module: " + red.path(jstr(&m, "path")) + "  " + red.free(jstr(&m, "sha256")));
            }
    } else {
        line("No program in this alert.");
    }
    line("");

    line("== LIVE CHECK NOW ==");
    line("Process: " + live.runText);
    if (live.imageExists) {
        line("Image file exists now: yes   size " + std::to_string(live.imageSize) + " bytes");
        if (live.shaTooBig) line("SHA-256 now: file too big to hash");
        else if (live.shaErr) line("SHA-256 now: could not read");
        else line("SHA-256 now: " + red.free(live.shaNow) + "   matches alert: " + (live.shaMatch ? "yes" : "no"));
        line("Signature now: " + red.free(live.sigDetail));
    } else if (proc && proc->type == mini_json::Value::Type::Object && !jstr(proc, "image").empty()) {
        line("Image file exists now: no");
    }
    line("");

    line("== ABA ==");
    line("Version: " + (env.version.empty() ? std::string("unknown") : env.version));
    line(std::string("Service: ") + (env.serviceInstalled ? (env.serviceRunning ? "running" : "stopped") : "not installed"));
    line("Heartbeat: " + (env.heartbeatIso.empty() ? std::string("?") : isoLocal(env.heartbeatIso, true)));
    line(std::string("File auditing: ") + (env.audit == 0 ? "on" : env.audit == 1 ? "off" : "could not ask"));
    line("Baits: " + std::to_string(env.baitsActive) + " active, " + std::to_string(env.baitsHealthy) + " healthy" +
         (env.baitsArmed >= 0 ? ", " + std::to_string(env.baitsArmed) + " watched" : ""));
    line("Alerts: " + (env.alertsTotal >= 0 ? std::to_string(env.alertsTotal) : std::string("?")) + " in history, open " +
         (env.alertsOpen >= 0 ? std::to_string(env.alertsOpen) : std::string("?")));
    line("Frozen: " + std::to_string(env.frozen) + "   Blocked: " + std::to_string(env.blocked) +
         "   Isolated: " + (env.isolated ? ("since " + isoLocal(env.isolatedSince, true)) : "no"));
    line("Settings: instantFreeze=" + std::string(env.instantFreeze ? "on" : "off") + " stallWatch=" +
         (env.stallWatch ? "on" : "off") + " autoUpdate=" + (env.autoUpdate ? "on" : "off") + " channel=" + env.channel);
    for (const HealthRow& h : env.health)
        line("Health " + red.free(h.name) + ": " + (h.ok ? "OK" : h.known ? "known" : "needs attention") + " " + red.free(h.detail));
    line("");

    line("== THIS PC ==");
    line("System: " + env.os + " " + env.arch);
    line("Computer name: " + red.pc(env.pcName));
    line("User: " + red.user(env.pcUser) + "   Administrator: " + (env.admin ? "yes" : "no"));
    unsigned long long h = env.uptimeSec / 3600, m = (env.uptimeSec % 3600) / 60;
    line("Uptime: " + std::to_string(h) + " h " + std::to_string(m) + " min   Memory: " + std::to_string(env.totalMemMB / 1024) +
         " GB   CPUs: " + std::to_string(env.cpus));
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    line("Local time: " + formatLocal(now, true));
    if (redact && !safeCards.empty()) {
        line("");
        line("(The same facts are shown as cards in this app's Summary and What it did tabs.)");
    }
    return out;
}

// ---------------------------------------------------------------- GUI

static const int IDC_COMBO = 101;
static const int IDC_EDIT = 102;
static const int IDC_REFRESH = 104;
static const int IDC_COPY = 105;
static const int IDC_REVEAL = 106;
static const int IDC_TAB_FIRST = 200; // 200..203: Summary, What it did, Safe, Private

// Same palette as ABA Any Test.
static const COLORREF C_BG = RGB(15, 20, 27);
static const COLORREF C_CARD = RGB(21, 28, 38);
static const COLORREF C_LINE = RGB(34, 44, 60);
static const COLORREF C_TEXT = RGB(232, 238, 246);
static const COLORREF C_MUTED = RGB(138, 152, 172);
static const COLORREF C_ACCENT = RGB(59, 130, 246);
static const COLORREF C_ACCENT_HOVER = RGB(77, 146, 255);
static const COLORREF C_ACCENT_DOWN = RGB(37, 99, 235);
static const COLORREF C_FIX = RGB(147, 197, 253);
static const COLORREF C_FIELD = RGB(21, 28, 38);
static const COLORREF C_LOG_BG = RGB(10, 14, 20);
static const COLORREF C_LOG_TEXT = RGB(203, 213, 225);
static const COLORREF C_WARN = RGB(245, 185, 66);
static const COLORREF C_RED = RGB(239, 68, 68);

struct WrappedCard {
    std::wstring title;
    std::vector<std::wstring> lines;
    int height = 0;
};

struct UI {
    HWND hwnd = nullptr;
    HWND combo = nullptr;
    HWND edit = nullptr;
    HWND refreshBtn = nullptr;
    HWND copyBtn = nullptr;
    HWND revealBtn = nullptr;
    HWND tabs[4]{};
    HFONT fTitle = nullptr, fSub = nullptr, fLabel = nullptr, fStatus = nullptr, fBtn = nullptr;
    HFONT fCardTitle = nullptr, fBody = nullptr, fMono = nullptr, fTab = nullptr;
    HBRUSH fieldBrush = nullptr;
    double scale = 1.0;
    int tab = 0;
    bool privateRevealed = false;
    std::vector<AlertEntry> alerts;
    int current = -1;
    Env env;
    LiveCheck live;
    std::vector<Card> summaryCards, didCards;
    std::vector<WrappedCard> wrapped;
    int contentH = 0, scrollY = 0;
    std::wstring safeText, privateText, pillText;
    int pillLevel = 0; // 0 ok/test, 1 warn, 2 problem
    bool hover[7]{};
    WNDPROC btnProc[7]{};
    std::string generated;
};

static UI g;

static HFONT makeFont(int pt, int weight, const wchar_t* face, int dpi) {
    return CreateFontW(-MulDiv(pt, dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

static int S(int v) { return (int)(v * g.scale + 0.5); }

static int listTopPx() { return S(246); }
static int buttonsY() {
    RECT rc{};
    if (g.hwnd) GetClientRect(g.hwnd, &rc);
    return rc.bottom - S(24) - S(38);
}
static int viewHeightPx() { return std::max(0, buttonsY() - S(14) - listTopPx()); }
static int contentRight() {
    RECT rc{};
    GetClientRect(g.hwnd, &rc);
    return rc.right - S(24);
}

// Wraps text to width with the given font. Returns wrapped lines.
static std::vector<std::wstring> wrapLines(HDC dc, HFONT font, const std::wstring& text, int width) {
    std::vector<std::wstring> out;
    if (width < 20) width = 20;
    HGDIOBJ old = SelectObject(dc, font);
    auto widthOf = [&](const std::wstring& s) {
        SIZE sz{};
        GetTextExtentPoint32W(dc, s.c_str(), (int)s.size(), &sz);
        return sz.cx;
    };
    std::wstring cur;
    size_t i = 0;
    while (i < text.size()) {
        // Take next word (with leading spaces).
        size_t j = i;
        while (j < text.size() && text[j] != L' ' && text[j] != L'\t') ++j;
        while (j < text.size() && (text[j] == L' ' || text[j] == L'\t')) ++j;
        std::wstring word = text.substr(i, j - i);
        i = j;
        std::wstring trial = cur + word;
        if (!cur.empty() && widthOf(trial) > width) {
            out.push_back(cur);
            cur.clear();
            // Trim leading spaces of the new line.
            size_t s = 0;
            while (s < word.size() && word[s] == L' ') ++s;
            word = word.substr(s);
            trial = word;
        }
        // A single word longer than the line: hard split.
        while (widthOf(trial) > width && trial.size() > 1) {
            size_t take = trial.size();
            while (take > 1 && widthOf(trial.substr(0, take)) > width) --take;
            out.push_back(trial.substr(0, take));
            trial = trial.substr(take);
        }
        cur = trial;
    }
    if (!cur.empty() || out.empty()) out.push_back(cur);
    SelectObject(dc, old);
    return out;
}

static void relayoutCards() {
    g.wrapped.clear();
    int width = contentRight() - S(24) - S(40);
    if (width < 60) width = 60;
    HDC dc = GetDC(g.hwnd);
    std::vector<Card>& cards = g.tab == 0 ? g.summaryCards : g.didCards;
    int total = S(10);
    for (const Card& c : cards) {
        WrappedCard w;
        w.title = u8to16(c.title);
        for (const std::string& ln : c.lines) {
            std::vector<std::wstring> parts = wrapLines(dc, g.fBody, u8to16(ln), width);
            for (auto& p : parts) w.lines.push_back(p);
        }
        int lineH = S(19);
        w.height = S(12) + S(22) + (int)w.lines.size() * lineH + S(10);
        total += w.height + S(10);
        g.wrapped.push_back(std::move(w));
    }
    if (dc) ReleaseDC(g.hwnd, dc);
    g.contentH = total;
    int maxScroll = std::max(0, g.contentH - viewHeightPx());
    if (g.scrollY > maxScroll) g.scrollY = maxScroll;
    if (g.scrollY < 0) g.scrollY = 0;
    SCROLLINFO si{};
    si.cbSize = sizeof si;
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = maxScroll > 0 ? g.contentH - 1 : 0;
    si.nPage = (UINT)std::max(1, viewHeightPx());
    si.nPos = g.scrollY;
    SetScrollInfo(g.hwnd, SB_VERT, &si, TRUE);
}

static void selectAlert(int idx);

static void layoutControls() {
    if (!g.hwnd) return;
    RECT rc{};
    GetClientRect(g.hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    int m = S(24);
    MoveWindow(g.combo, m, S(106), W - 2 * m, S(250), TRUE);

    // Tabs.
    const wchar_t* names[4] = {L"Summary", L"What it did", L"Safe diagnostics", L"Private diagnostics"};
    int widths[4] = {S(110), S(130), S(160), S(170)};
    int x = m;
    for (int i = 0; i < 4; ++i) {
        MoveWindow(g.tabs[i], x, S(196), widths[i], S(34), TRUE);
        x += widths[i] + S(8);
    }

    int bh = S(38), bw = S(150), cw = S(150);
    int btnY = H - m - bh;
    MoveWindow(g.refreshBtn, W - m - bw, btnY, bw, bh, TRUE);
    MoveWindow(g.copyBtn, W - m - bw - S(10) - cw, btnY, cw, bh, TRUE);

    // Content area.
    int top = listTopPx(), vh = viewHeightPx();
    int editTop = top;
    if (g.tab == 3) editTop = top + S(26);
    int editH = std::max(S(60), vh - (editTop - top));
    MoveWindow(g.edit, m, editTop, W - 2 * m - S(8), editH, TRUE);
    MoveWindow(g.revealBtn, (W - S(230)) / 2, top + S(70), S(230), S(40), TRUE);

    bool showEdit = (g.tab == 2) || (g.tab == 3 && g.privateRevealed);
    ShowWindow(g.edit, showEdit ? SW_SHOW : SW_HIDE);
    ShowWindow(g.revealBtn, (g.tab == 3 && !g.privateRevealed) ? SW_SHOW : SW_HIDE);

    relayoutCards();
    InvalidateRect(g.hwnd, nullptr, FALSE);
}

static void setEditText(const std::wstring& text) {
    if (!g.edit) return;
    SetWindowTextW(g.edit, text.c_str());
    SendMessageW(g.edit, EM_SETSEL, 0, 0);
    SendMessageW(g.edit, EM_SCROLLCARET, 0, 0);
}

static void applyTab() {
    // Sync edit content with the current tab, and layout.
    if (g.tab == 2) {
        setEditText(g.safeText);
    } else if (g.tab == 3) {
        g.privateRevealed = false;
        SetWindowTextW(g.edit, L"");
    }
    g.scrollY = 0;
    layoutControls();
}

static void copyCurrentReport() {
    std::wstring text;
    if (g.tab == 3 && g.privateRevealed) text = g.privateText;
    else text = g.safeText;
    if (text.empty()) return;
    if (!OpenClipboard(g.hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) {
            memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

// Loads the alert at idx and rebuilds cards, texts and the live check.
static void selectAlert(int idx) {
    g.current = idx;
    g.summaryCards.clear();
    g.didCards.clear();
    g.wrapped.clear();
    g.safeText.clear();
    g.privateText.clear();
    g.pillText = L"No alert selected.";
    g.pillLevel = 1;
    g.live = LiveCheck();
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    g.generated = formatLocal(now, true);

    if (idx < 0 || idx >= (int)g.alerts.size()) {
        layoutControls();
        if (g.tab == 2) setEditText(L"");
        return;
    }
    std::string text;
    mini_json::Value alert;
    if (!readFileBytes(u8to16(g.alerts[idx].file), text) || !mini_json::parse(text, alert, nullptr)) {
        g.pillText = L"Could not read this alert file.";
        g.pillLevel = 2;
        layoutControls();
        return;
    }
    gatherEnv(g.env);
    const mini_json::Value* proc = alert.find("process");
    gatherLive(alert, jstr(proc, "image"), proc ? std::to_string(jint(proc, "createTime", 0)) : std::string(),
               jstr(proc, "sha256"), g.live);
    buildCards(alert, g.env, g.live, g.summaryCards, g.didCards);
    g.safeText = u8to16(buildReport(alert, g.env, g.live, true, g.summaryCards, g.generated));
    g.privateText = u8to16(buildReport(alert, g.env, g.live, false, g.summaryCards, g.generated));

    bool test = jbool(&alert, "test", false);
    std::string img = proc ? fileNameOf(jstr(proc, "image")) : std::string();
    if (img.empty()) img = "a program";
    std::wstring p;
    if (test) {
        p = u8to16("TEST alert: " + img + " was caught. ABA marked this as a test.");
        g.pillLevel = 0;
    } else if (jbool(&alert, "test", false)) {
        g.pillLevel = 0;
    } else {
        p = u8to16("REAL alert: " + img + " was caught. Sensitive details are hidden below.");
        g.pillLevel = 1;
    }
    g.pillText = p;
    g.scrollY = 0;
    if (g.tab == 2) setEditText(g.safeText);
    layoutControls();
}

// Draws the tab/button control as a rounded pill.
static void drawOwnerButton(const DRAWITEMSTRUCT* dis) {
    bool primary = (dis->CtlID == IDC_REFRESH);
    bool secondary = (dis->CtlID == IDC_COPY || dis->CtlID == IDC_REVEAL);
    bool tabBtn = (dis->CtlID >= IDC_TAB_FIRST && dis->CtlID < IDC_TAB_FIRST + 4);
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    int hi = -1;
    if (dis->CtlID == IDC_REFRESH) hi = 0;
    else if (dis->CtlID == IDC_COPY) hi = 1;
    else if (dis->CtlID == IDC_REVEAL) hi = 2;
    else if (tabBtn) hi = 3 + (dis->CtlID - IDC_TAB_FIRST);
    bool hover = hi >= 0 && hi < 7 ? g.hover[hi] : false;

    COLORREF fill, text, border;
    if (primary) {
        fill = disabled ? RGB(30, 62, 52) : pressed ? C_ACCENT_DOWN : hover ? C_ACCENT_HOVER : C_ACCENT;
        text = disabled ? RGB(120, 150, 138) : RGB(255, 255, 255);
        border = fill;
    }     else if (secondary) {
        fill = disabled ? RGB(18, 24, 34) : pressed ? RGB(30, 41, 59) : hover ? RGB(26, 35, 49) : RGB(20, 27, 38);
        text = disabled ? RGB(100, 116, 139) : C_LOG_TEXT;
        border = disabled ? C_LINE : RGB(60, 75, 98);
    } else {
        // Tab buttons.
        bool active = tabBtn && (dis->CtlID - IDC_TAB_FIRST) == g.tab;
        if (active) {
            fill = RGB(30, 58, 95);
            text = RGB(191, 219, 254);
            border = C_ACCENT;
        } else {
            fill = pressed ? RGB(30, 41, 59) : hover ? RGB(26, 35, 49) : RGB(20, 27, 38);
            text = RGB(203, 213, 225);
            border = disabled ? C_LINE : RGB(60, 75, 98);
        }
    }

    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(dis->hDC, b);
    HGDIOBJ op = SelectObject(dis->hDC, p);
    RoundRect(dis->hDC, dis->rcItem.left, dis->rcItem.top, dis->rcItem.right, dis->rcItem.bottom, S(10), S(10));
    SelectObject(dis->hDC, op);
    SelectObject(dis->hDC, ob);
    DeleteObject(p);
    DeleteObject(b);

    wchar_t txt[64] = L"";
    GetWindowTextW(dis->hwndItem, txt, 64);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, text);
    HGDIOBJ of = SelectObject(dis->hDC, tabBtn ? g.fTab : g.fBtn);
    RECT r = dis->rcItem;
    if (tabBtn) r.bottom -= S(2);
    DrawTextW(dis->hDC, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(dis->hDC, of);

    if ((dis->itemState & ODS_FOCUS) && !disabled) {
        RECT f = dis->rcItem;
        InflateRect(&f, -S(4), -S(4));
        HPEN fp = CreatePen(PS_SOLID, 1, primary ? RGB(180, 255, 220) : C_ACCENT);
        HGDIOBJ ofp = SelectObject(dis->hDC, fp);
        HGDIOBJ onb = SelectObject(dis->hDC, GetStockObject(NULL_BRUSH));
        RoundRect(dis->hDC, f.left, f.top, f.right, f.bottom, S(7), S(7));
        SelectObject(dis->hDC, onb);
        SelectObject(dis->hDC, ofp);
        DeleteObject(fp);
    }
}

static void drawOwnerCombo(const DRAWITEMSTRUCT* dis) {
    UINT idx = dis->itemID;
    bool empty = false;
    if (idx == (UINT)-1) {
        int c = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
        if (c < 0) empty = true;
        else idx = (UINT)c;
    }
    bool inList = (dis->itemState & ODS_COMBOBOXEDIT) == 0;
    bool selected = (dis->itemState & ODS_SELECTED) != 0;
    COLORREF bg = C_FIELD;
    if (inList && selected) bg = C_ACCENT_DOWN;
    HBRUSH b = CreateSolidBrush(bg);
    FillRect(dis->hDC, &dis->rcItem, b);
    DeleteObject(b);

    std::wstring text;
    if (!empty) {
        int len = (int)SendMessageW(g.combo, CB_GETLBTEXTLEN, idx, 0);
        if (len > 0) {
            text.resize((size_t)len + 1);
            SendMessageW(g.combo, CB_GETLBTEXT, idx, (LPARAM)&text[0]);
            text.resize((size_t)len);
        }
    } else {
        text = L"(no alerts found in the ABA alerts folder)";
    }
    RECT tr = dis->rcItem;
    tr.left += S(10);
    tr.right -= S(6);
    SetBkMode(dis->hDC, TRANSPARENT);
    COLORREF fg = C_TEXT;
    if (empty) fg = RGB(100, 116, 108);
    else if (inList && selected) fg = RGB(255, 255, 255);
    if (dis->itemState & ODS_DISABLED) fg = RGB(100, 116, 108);
    SetTextColor(dis->hDC, fg);
    HGDIOBJ of = SelectObject(dis->hDC, g.fSub);
    DrawTextW(dis->hDC, text.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(dis->hDC, of);
}

static void paintWindow(HWND hwnd, HDC dc) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    if (rc.right <= 0 || rc.bottom <= 0) return;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
    HGDIOBJ oldBmp = SelectObject(mem, bmp);
    int saved = SaveDC(mem);
    HGDIOBJ trash[32];
    int ntrash = 0;

    HBRUSH bg = CreateSolidBrush(C_BG);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);
    int m = S(24);

    // Icon: green rounded tile with a white pulse line.
    RECT ico{m, S(18), m + S(44), S(62)};
    HBRUSH ab = CreateSolidBrush(C_ACCENT);
    HPEN ap = CreatePen(PS_SOLID, 1, C_ACCENT);
    SelectObject(mem, ab);
    SelectObject(mem, ap);
    RoundRect(mem, ico.left, ico.top, ico.right, ico.bottom, S(12), S(12));
    SelectObject(mem, GetStockObject(NULL_PEN));
    HPEN cpen = CreatePen(PS_SOLID, S(3), RGB(255, 255, 255));
    SelectObject(mem, cpen);
    POINT pulse[5] = {{m + S(9), S(44)}, {m + S(16), S(44)}, {m + S(20), S(34)}, {m + S(25), S(51)}, {m + S(35), S(40)}};
    Polyline(mem, pulse, 5);
    trash[ntrash++] = cpen;
    trash[ntrash++] = ap;
    trash[ntrash++] = ab;

    SetBkMode(mem, TRANSPARENT);

    SelectObject(mem, g.fTitle);
    SetTextColor(mem, C_TEXT);
    RECT tr{m + S(58), S(10), rc.right - m, S(44)};
    DrawTextW(mem, L"ABA Alert Diagnostics", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(mem, g.fSub);
    SetTextColor(mem, C_MUTED);
    RECT sr{m + S(58), S(44), rc.right - m, S(66)};
    DrawTextW(mem, L"Reads one alert, hides private details, and adds facts about ABA, the program and this PC.",
              -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(mem, g.fLabel);
    SetTextColor(mem, C_MUTED);
    RECT lr{m, S(88), rc.right - m, S(104)};
    DrawTextW(mem, L"ALERT TO INSPECT", -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Status pill.
    RECT pill{m, S(142), rc.right - m, S(178)};
    COLORREF pbg, pfg, pdot;
    if (g.pillLevel == 2) {
        pbg = RGB(45, 22, 22); pfg = RGB(248, 113, 113); pdot = C_RED;
    } else if (g.pillLevel == 1) {
        pbg = RGB(42, 35, 21); pfg = C_WARN; pdot = C_WARN;
    } else {
        pbg = RGB(18, 42, 29); pfg = RGB(74, 222, 128); pdot = RGB(34, 197, 94);
    }
    HBRUSH pb = CreateSolidBrush(pbg);
    HPEN pp = CreatePen(PS_SOLID, 1, pbg);
    SelectObject(mem, pb);
    SelectObject(mem, pp);
    RoundRect(mem, pill.left, pill.top, pill.right, pill.bottom, S(10), S(10));
    HBRUSH db = CreateSolidBrush(pdot);
    SelectObject(mem, db);
    SelectObject(mem, GetStockObject(NULL_PEN));
    Ellipse(mem, pill.left + S(14), pill.top + S(13), pill.left + S(24), pill.top + S(23));
    trash[ntrash++] = db;
    trash[ntrash++] = pp;
    trash[ntrash++] = pb;
    SelectObject(mem, g.fStatus);
    SetTextColor(mem, pfg);
    RECT str{pill.left + S(34), pill.top, pill.right - S(12), pill.bottom};
    DrawTextW(mem, g.pillText.c_str(), -1, &str, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Frame around the edit box.
    if (g.tab == 2 || (g.tab == 3 && g.privateRevealed)) {
        HBRUSH lb = CreateSolidBrush(C_LINE);
        int top = listTopPx();
        if (g.tab == 3) {
            // Warning banner.
            SelectObject(mem, g.fStatus);
            SetTextColor(mem, C_WARN);
            RECT wr{m, top, rc.right - m, top + S(24)};
            DrawTextW(mem, L"Private data may include names, paths, commands and secret tokens. Never post this publicly.",
                      -1, &wr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        int editTop = g.tab == 3 ? top + S(26) : top;
        RECT lf{m - 1, editTop - 1, rc.right - m + 1, top + viewHeightPx() + 1};
        FillRect(mem, &lf, lb);
        DeleteObject(lb);
    }

    // Cards on the Summary and What it did tabs.
    if (g.tab == 0 || g.tab == 1) {
        int top = listTopPx(), vh = viewHeightPx();
        int savedList = SaveDC(mem);
        IntersectClipRect(mem, 0, top, rc.right, top + vh);
        int y = top - g.scrollY;
        int gap = S(10);
        int cardRight = contentRight();
        for (const WrappedCard& c : g.wrapped) {
            if (y + c.height >= top && y <= top + vh) {
                RECT cr{m, y, cardRight, y + c.height};
                HBRUSH cb = CreateSolidBrush(C_CARD);
                HPEN cp = CreatePen(PS_SOLID, 1, C_LINE);
                SelectObject(mem, cb);
                SelectObject(mem, cp);
                RoundRect(mem, cr.left, cr.top, cr.right, cr.bottom, S(10), S(10));
                SelectObject(mem, GetStockObject(NULL_PEN));
                SelectObject(mem, GetStockObject(NULL_BRUSH));
                DeleteObject(cp);
                DeleteObject(cb);

                int tx = cr.left + S(20), rx = cr.right - S(16);
                SelectObject(mem, g.fCardTitle);
                SetTextColor(mem, C_TEXT);
                RECT nr{tx, cr.top + S(10), rx, cr.top + S(32)};
                DrawTextW(mem, c.title.c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                SelectObject(mem, g.fBody);
                int ly = cr.top + S(32);
                for (const auto& ln : c.lines) {
                    SetTextColor(mem, C_TEXT);
                    RECT lrect{tx, ly, rx, ly + S(19)};
                    DrawTextW(mem, ln.c_str(), -1, &lrect, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    ly += S(19);
                }
            }
            y += c.height + gap;
        }
        RestoreDC(mem, savedList);
    }

    // Footer hint above the buttons.
    SelectObject(mem, g.fLabel);
    SetTextColor(mem, C_MUTED);
    RECT fr{m, buttonsY() - S(22), rc.right - m, buttonsY() - S(6)};
    const wchar_t* hint = g.tab == 3 && g.privateRevealed
                              ? L"Private preview: do not post this publicly."
                              : L"Safe view: user names, computer name, paths, command arguments, links, addresses and tokens are removed.";
    DrawTextW(mem, hint, -1, &fr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    RestoreDC(mem, saved);
    for (int i = 0; i < ntrash; ++i) DeleteObject(trash[i]);
    BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

static LRESULT CALLBACK btnHoverProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam) {
    int hi = -1;
    if (h == g.refreshBtn) hi = 0;
    else if (h == g.copyBtn) hi = 1;
    else if (h == g.revealBtn) hi = 2;
    else {
        for (int i = 0; i < 4; ++i)
            if (h == g.tabs[i]) hi = 3 + i;
    }
    WNDPROC old = hi >= 0 && hi < 7 ? g.btnProc[hi] : nullptr;
    if (!old) return DefWindowProcW(h, msg, wParam, lParam);
    if (msg == WM_MOUSEMOVE) {
        if (!g.hover[hi]) {
            g.hover[hi] = true;
            TRACKMOUSEEVENT tme{sizeof tme, TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            InvalidateRect(h, nullptr, TRUE);
        }
    } else if (msg == WM_MOUSELEAVE) {
        if (g.hover[hi]) {
            g.hover[hi] = false;
            InvalidateRect(h, nullptr, TRUE);
        }
    } else if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old);
    }
    return CallWindowProcW(old, h, msg, wParam, lParam);
}

static void refreshAlerts() {
    std::string keepFile = (g.current >= 0 && g.current < (int)g.alerts.size()) ? g.alerts[g.current].file : std::string();
    g.alerts = listAlerts();
    SendMessageW(g.combo, CB_RESETCONTENT, 0, 0);
    int sel = 0;
    bool foundKeep = false;
    for (size_t i = 0; i < g.alerts.size(); ++i) {
        const AlertEntry& e = g.alerts[i];
        std::string label = isoLocal(e.timeIso) + "  |  ";
        if (e.test) label += "[TEST] ";
        label += e.title.empty() ? std::string("(no title)") : e.title;
        if (label.size() > 110) label = label.substr(0, 107) + "...";
        std::wstring w = u8to16(label);
        SendMessageW(g.combo, CB_ADDSTRING, 0, (LPARAM)w.c_str());
        if (!keepFile.empty() && e.file == keepFile) {
            sel = (int)i;
            foundKeep = true;
        }
    }
    if (g.alerts.empty()) {
        EnableWindow(g.combo, FALSE);
        selectAlert(-1);
        return;
    }
    EnableWindow(g.combo, TRUE);
    if (!foundKeep) {
        // Default: the newest real alert; if all are tests, the newest.
        sel = 0;
        for (size_t i = 0; i < g.alerts.size(); ++i) {
            if (!g.alerts[i].test) {
                sel = (int)i;
                break;
            }
        }
    }
    SendMessageW(g.combo, CB_SETCURSEL, (WPARAM)sel, 0);
    selectAlert(sel);
}

static LRESULT CALLBACK wndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g.hwnd = hwnd;
            HDC screen = GetDC(hwnd);
            int dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
            if (screen) ReleaseDC(hwnd, screen);
            if (dpi <= 0) dpi = 96;
            g.scale = dpi / 96.0;

            g.fTitle = makeFont(21, 700, L"Segoe UI", dpi);
            g.fSub = makeFont(10, FW_NORMAL, L"Segoe UI", dpi);
            g.fLabel = makeFont(8, 600, L"Segoe UI", dpi);
            g.fStatus = makeFont(10, 600, L"Segoe UI", dpi);
            g.fBtn = makeFont(10, 600, L"Segoe UI", dpi);
            g.fTab = makeFont(10, 600, L"Segoe UI", dpi);
            g.fCardTitle = makeFont(11, 700, L"Segoe UI", dpi);
            g.fBody = makeFont(10, FW_NORMAL, L"Segoe UI", dpi);
            g.fMono = makeFont(10, FW_NORMAL, L"Consolas", dpi);
            g.fieldBrush = CreateSolidBrush(C_LOG_BG);

            HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
            g.combo = CreateWindowExW(0, L"COMBOBOX", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL |
                                          CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                                      0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_COMBO, inst, nullptr);
            g.edit = CreateWindowExW(0, L"EDIT", L"",
                                     WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL,
                                     0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_EDIT, inst, nullptr);
            g.refreshBtn = CreateWindowExW(0, L"BUTTON", L"Refresh",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                           0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_REFRESH, inst, nullptr);
            g.copyBtn = CreateWindowExW(0, L"BUTTON", L"Copy report",
                                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                        0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_COPY, inst, nullptr);
            g.revealBtn = CreateWindowExW(0, L"BUTTON", L"Show private preview",
                                          WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
                                          0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_REVEAL, inst, nullptr);
            const wchar_t* names[4] = {L"Summary", L"What it did", L"Safe diagnostics", L"Private diagnostics"};
            for (int i = 0; i < 4; ++i) {
                g.tabs[i] = CreateWindowExW(0, L"BUTTON", names[i],
                                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                            0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)(IDC_TAB_FIRST + i), inst, nullptr);
            }

            SendMessageW(g.combo, WM_SETFONT, (WPARAM)g.fSub, TRUE);
            SendMessageW(g.combo, CB_SETDROPPEDWIDTH, (WPARAM)S(780), 0);
            SendMessageW(g.edit, WM_SETFONT, (WPARAM)g.fMono, TRUE);

            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, 20, &dark, sizeof dark);
            SetWindowTheme(g.combo, L"DarkMode_Explorer", nullptr);
            SetWindowTheme(g.edit, L"DarkMode_Explorer", nullptr);
            SetWindowTheme(hwnd, L"DarkMode_Explorer", nullptr);

            HWND handles[7] = {g.refreshBtn, g.copyBtn, g.revealBtn, g.tabs[0], g.tabs[1], g.tabs[2], g.tabs[3]};
            for (int i = 0; i < 7; ++i) {
                if (!handles[i]) continue;
                g.btnProc[i] = (WNDPROC)SetWindowLongPtrW(handles[i], GWLP_WNDPROC, (LONG_PTR)btnHoverProc);
            }
            refreshAlerts();
            return 0;
        }
        case WM_MEASUREITEM: {
            MEASUREITEMSTRUCT* mis = (MEASUREITEMSTRUCT*)lParam;
            if (mis && mis->CtlID == IDC_COMBO) {
                mis->itemHeight = (UINT)S(28);
                return TRUE;
            }
            break;
        }
        case WM_DRAWITEM: {
            const DRAWITEMSTRUCT* dis = (const DRAWITEMSTRUCT*)lParam;
            if (!dis) break;
            if (dis->CtlID == IDC_COMBO) {
                drawOwnerCombo(dis);
                return TRUE;
            }
            drawOwnerButton(dis);
            return TRUE;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(hwnd, &ps);
            paintWindow(hwnd, dc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_SIZE:
            layoutControls();
            return 0;
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLOREDIT: {
            HWND c = (HWND)lParam;
            if (c == g.edit) {
                HDC dc = (HDC)wParam;
                SetTextColor(dc, C_LOG_TEXT);
                SetBkColor(dc, C_LOG_BG);
                return (LRESULT)(INT_PTR)g.fieldBrush;
            }
            break;
        }
        case WM_MOUSEWHEEL: {
            if (g.tab == 0 || g.tab == 1) {
                int delta = GET_WHEEL_DELTA_WPARAM(wParam);
                int lines = delta / WHEEL_DELTA;
                if (lines == 0) lines = delta > 0 ? 1 : -1;
                g.scrollY -= lines * S(70);
                relayoutCards();
                InvalidateRect(g.hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_VSCROLL: {
            if (g.tab == 0 || g.tab == 1) {
                SCROLLINFO si{};
                si.cbSize = sizeof si;
                si.fMask = SIF_ALL;
                GetScrollInfo(hwnd, SB_VERT, &si);
                int pos = g.scrollY;
                switch (LOWORD(wParam)) {
                    case SB_LINEUP: pos -= S(40); break;
                    case SB_LINEDOWN: pos += S(40); break;
                    case SB_PAGEUP: pos -= viewHeightPx(); break;
                    case SB_PAGEDOWN: pos += viewHeightPx(); break;
                    case SB_THUMBTRACK: case SB_THUMBPOSITION: pos = si.nTrackPos; break;
                    case SB_TOP: pos = 0; break;
                    case SB_BOTTOM: pos = g.contentH; break;
                    default: break;
                }
                g.scrollY = pos;
                relayoutCards();
                InvalidateRect(g.hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == IDC_COMBO && code == CBN_SELCHANGE) {
                int sel = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
                selectAlert(sel);
                InvalidateRect(g.combo, nullptr, TRUE);
            } else if (id == IDC_REFRESH && code == BN_CLICKED) {
                refreshAlerts();
            } else if (id == IDC_COPY && code == BN_CLICKED) {
                copyCurrentReport();
            } else if (id == IDC_REVEAL && code == BN_CLICKED) {
                g.privateRevealed = true;
                setEditText(g.privateText);
                layoutControls();
            } else if (id >= IDC_TAB_FIRST && id < IDC_TAB_FIRST + 4 && code == BN_CLICKED) {
                g.tab = id - IDC_TAB_FIRST;
                applyTab();
            }
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int showCmd) {
    SetProcessDPIAware();

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.lpszClassName = L"AbaAlertDiagWindow";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<ULONG_PTR>(COLOR_WINDOW + 1));
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    if (!RegisterClassW(&wc)) return 1;

    HDC screen = GetDC(nullptr);
    int dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen) ReleaseDC(nullptr, screen);
    if (dpi <= 0) dpi = 96;
    double s = dpi / 96.0;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VSCROLL | WS_CLIPCHILDREN;
    RECT rc{0, 0, (LONG)(960 * s + 0.5), (LONG)(720 * s + 0.5)};
    AdjustWindowRectEx(&rc, style, FALSE, 0);

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - w) / 2;
    int y = work.top + ((work.bottom - work.top) - h) / 2;
    if (x < work.left) x = work.left;
    if (y < work.top) y = work.top;

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"ABA Alert Diagnostics", style,
                                x, y, w, h, nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;

    ShowWindow(hwnd, showCmd ? showCmd : SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    SetFocus(g.combo);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
