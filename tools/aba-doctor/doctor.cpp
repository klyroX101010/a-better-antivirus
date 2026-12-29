// ABA Doctor - a simple GUI view of ABA's health checks (the same checks as
// `aba doctor`), without calling `aba` and without showing private details:
// user names, account IDs, file paths, program names and alert contents are
// hidden, so the report is safe to share.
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
#include <tlhelp32.h>
#include <winsvc.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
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

static unsigned long long fileTimeToU64(const FILETIME& ft) {
    return ((unsigned long long)ft.dwHighDateTime << 32) | (unsigned long long)ft.dwLowDateTime;
}

static FILETIME u64ToFileTime(unsigned long long v) {
    FILETIME ft{};
    ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

// Parses an ISO 8601 time (as ABA writes them) into a UTC FILETIME.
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
    // Time zone: "Z", "+HH:MM", "-HH:MM", "+HHMM", "-HHMM" or none (UTC).
    size_t tz = s.find_first_of("Z+-", 10);
    if (tz != std::string::npos && s[tz] != 'Z') {
        int sign = s[tz] == '-' ? -1 : 1;
        int oh = 0, om = 0;
        std::string rest = s.substr(tz + 1);
        bool parsed = false;
        if (rest.find(':') != std::string::npos) {
            parsed = sscanf(rest.c_str(), "%2d:%2d", &oh, &om) >= 1;
        } else {
            parsed = sscanf(rest.c_str(), "%2d%2d", &oh, &om) >= 1;
        }
        if (parsed) {
            long long offMin = (long long)oh * 60 + om;
            long long delta = (long long)sign * offMin * 60LL * 10000000LL;
            if (v > (unsigned long long)delta) v -= (unsigned long long)delta;
        }
    }
    out = u64ToFileTime(v);
    return true;
}

static std::string formatLocal(const FILETIME& utc) {
    FILETIME lft{}, ft{};
    ft = utc;
    if (!FileTimeToLocalFileTime(&ft, &lft)) lft = ft;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&lft, &st)) return "?";
    char buf[40];
    snprintf(buf, sizeof buf, "%04u-%02u-%02u %02u:%02u", (unsigned)st.wYear, (unsigned)st.wMonth,
             (unsigned)st.wDay, (unsigned)st.wHour, (unsigned)st.wMinute);
    return buf;
}

static std::string formatClock(const FILETIME& utc) {
    FILETIME lft{}, ft{};
    ft = utc;
    if (!FileTimeToLocalFileTime(&ft, &lft)) lft = ft;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&lft, &st)) return "?";
    char buf[20];
    snprintf(buf, sizeof buf, "%02u:%02u", (unsigned)st.wHour, (unsigned)st.wMinute);
    return buf;
}

static std::string lowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

static bool fileExists(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    return GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad) != FALSE;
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

// ---------------------------------------------------------------- masking

// Replaces anything that looks private with [hidden]: drive and UNC paths,
// words with a slash or an "@", and the known secrets (user name, account ID).
static std::string maskText(const std::string& in, const std::vector<std::string>& secrets) {
    std::string out;
    out.reserve(in.size() + 16);
    size_t i = 0;
    auto isEnd = [](unsigned char c) {
        return c <= ' ' || c == '"' || c == '\'' || c == ',' || c == ';' || c == ')' || c == '(';
    };
    while (i < in.size()) {
        // Drive path: X:\...
        bool drive = (i + 2 < in.size() && isalpha((unsigned char)in[i]) && in[i + 1] == ':' && in[i + 2] == '\\');
        // UNC path: \\...
        bool unc = (i + 1 < in.size() && in[i] == '\\' && in[i + 1] == '\\');
        if (drive || unc) {
            size_t j = i;
            while (j < in.size() && !isEnd((unsigned char)in[j])) ++j;
            out += "[hidden]";
            i = j;
            continue;
        }
        if (in[i] == '"' || in[i] == '\'') {
            char q = in[i];
            size_t j = in.find(q, i + 1);
            if (j != std::string::npos) {
                std::string inner = in.substr(i + 1, j - i - 1);
                if (inner.find('\\') != std::string::npos || inner.find('/') != std::string::npos ||
                    inner.find('@') != std::string::npos) {
                    out += "[hidden]";
                    i = j + 1;
                    continue;
                }
            }
        }
        if (isEnd((unsigned char)in[i])) {
            out += in[i++];
            continue;
        }
        size_t j = i;
        while (j < in.size() && !isEnd((unsigned char)in[j])) ++j;
        std::string word = in.substr(i, j - i);
        bool hide = word.find('\\') != std::string::npos || word.find('/') != std::string::npos ||
                    word.find('@') != std::string::npos;
        std::string lw = lowerAscii(word);
        for (const std::string& sec : secrets) {
            if (sec.size() >= 2 && lw == lowerAscii(sec)) {
                hide = true;
                break;
            }
        }
        if (hide) {
            out += "[hidden]";
        } else {
            for (const std::string& sec : secrets) {
                if (sec.size() >= 3) {
                    std::string ls = lowerAscii(sec);
                    size_t pos = 0;
                    while ((pos = lw.find(ls, pos)) != std::string::npos) {
                        word.replace(pos, ls.size(), "[hidden]");
                        lw = lowerAscii(word);
                        pos += 8;
                    }
                }
            }
            out += word;
        }
        i = j;
    }
    return out;
}

// ---------------------------------------------------------------- checks

enum Level { L_OK = 0, L_NOTE = 1, L_WARN = 2, L_PROB = 3 };

struct Check {
    int level = L_OK;
    std::wstring name;
    std::wstring detail;
    std::wstring fix;
};

struct Snapshot {
    std::vector<Check> checks;
    int overall = L_OK;
    bool configOk = false;
    bool stateOk = false;
    bool publicOk = false;
    std::string version;
    std::string heartbeatIso;
    bool heartbeatValid = false;
    FILETIME heartbeat{};
    bool serviceRunning = false;
    std::vector<std::string> secrets;
};

// Live query of Windows' "File System" audit policy: 0 = on, 1 = off, 2 = could not ask.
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
    // Windows' locale-independent "File System" subcategory GUID.
    GUID g = {0x0CCE921D, 0x69AE, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
    AuditPolicyInfo* out = nullptr;
    if (q(&g, 1, &out) != 0 || !out) return 2;
    ULONG info = out->info;
    if (f) f(out);
    return (info & 0x1) != 0 ? 0 : 1;
}

static bool queryServiceRunning(bool& installed) {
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

static bool regCiValue(const wchar_t* name, unsigned long long& val) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS)
        return false;
    BYTE buf[16]{};
    DWORD sz = sizeof buf, type = 0;
    bool ok = false;
    if (RegQueryValueExW(k, name, nullptr, &type, buf, &sz) == ERROR_SUCCESS) {
        if (type == REG_DWORD && sz >= 4) {
            val = *(DWORD*)buf;
            ok = true;
        } else if (type == REG_QWORD && sz >= 8) {
            val = *(unsigned long long*)buf;
            ok = true;
        }
    }
    RegCloseKey(k);
    return ok;
}

static int countAlertsFiles(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.json").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) ++n;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int countSyncToolsRunning() {
    static const wchar_t* names[] = {
        L"onedrive.exe", L"dropbox.exe", L"googledrivefs.exe", L"icloudckks.exe",
        L"bztransmit.exe", L"bztransmit64.exe", L"crashplanservice.exe", L"reflectbin.exe",
        L"veeam.endpoint.service.exe", L"syncthing.exe", L"megasync.exe"};
    int found = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            for (const wchar_t* n : names) {
                if (_wcsicmp(pe.szExeFile, n) == 0) {
                    ++found;
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static void runChecks(Snapshot& snap) {
    snap = Snapshot();
    std::wstring dataDir = programDataDir();

    // --- read the data files (never change them)
    std::string cfgText, stateText, pubText;
    bool cfgRead = readFileBytes(dataDir + L"\\config.json", cfgText);
    bool stateRead = readFileBytes(dataDir + L"\\state.json", stateText);
    bool pubRead = readFileBytes(dataDir + L"\\public\\status.json", pubText);
    mini_json::Value cfg, state, pub;
    bool cfgOk = cfgRead && mini_json::parse(cfgText, cfg, nullptr);
    bool stateOk = stateRead && mini_json::parse(stateText, state, nullptr);
    bool pubOk = pubRead && mini_json::parse(pubText, pub, nullptr);

    snap.configOk = cfgOk;
    snap.stateOk = stateOk;
    snap.publicOk = pubOk;

    // Secrets to hide anywhere they may show up.
    if (cfgOk) {
        const mini_json::Value* user = cfg.find("user");
        std::string name = jstr(user, "name");
        std::string sid = jstr(user, "sid");
        if (!name.empty()) snap.secrets.push_back(name);
        if (!sid.empty()) snap.secrets.push_back(sid);
    }

    auto add = [&snap](int level, const std::wstring& name, const std::wstring& detail, const std::wstring& fix = L"") {
        Check c;
        c.level = level;
        c.name = name;
        c.detail = detail;
        c.fix = fix;
        snap.checks.push_back(c);
        if (level > snap.overall) snap.overall = level;
    };

    // --- Installed
    if (!cfgOk) {
        add(L_PROB, L"ABA is not installed", L"The ABA settings were not found on this PC. ABA does not protect this PC.");
    } else {
        std::string since = "(date unknown)";
        FILETIME ft{};
        if (parseIsoUtc(jstr(&cfg, "installedAt"), ft)) since = formatLocal(ft);
        add(L_OK, L"Installed", L"ABA is set up on this PC. Installed " + u8to16(since) + L".");
    }

    // --- Service
    bool installed = false;
    bool running = queryServiceRunning(installed);
    snap.serviceRunning = running;

    // Heartbeat (from state.json, else from the public status file).
    const mini_json::Value* hbSrc = nullptr;
    if (stateOk) hbSrc = state.find("heartbeat");
    if (!hbSrc && pubOk) hbSrc = pub.find("heartbeat");
    if (hbSrc && hbSrc->type == mini_json::Value::Type::String) {
        snap.heartbeatIso = hbSrc->string;
        snap.heartbeatValid = parseIsoUtc(snap.heartbeatIso, snap.heartbeat);
    }

    if (!installed) {
        add(L_PROB, L"Service", L"The protection service is not installed. ABA is not protecting this PC.",
            L"Run: aba doctor --fix");
    } else if (!running) {
        add(L_PROB, L"Service", L"The protection service is stopped. ABA is not protecting this PC.",
            L"Start the service, or run: aba doctor --fix");
    } else {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        long long ageSec = -1;
        if (snap.heartbeatValid) ageSec = ((long long)fileTimeToU64(now) - (long long)fileTimeToU64(snap.heartbeat)) / 10000000LL;
        if (ageSec < 0 || ageSec > 180) {
            std::wstring d = L"The protection service is running, but its last heartbeat is too old";
            if (snap.heartbeatValid) d += L" (last at " + u8to16(formatClock(snap.heartbeat)) + L")";
            d += L". It may be stalled.";
            add(L_WARN, L"Service", d, L"Run: aba doctor --fix");
        } else {
            std::wstring d = L"The protection service is running.";
            if (snap.heartbeatValid) d += L" Last heartbeat at " + u8to16(formatClock(snap.heartbeat)) + L".";
            add(L_OK, L"Service", d);
        }
    }

    // --- Health items the service wrote itself
    bool fileAuditDone = false;
    if (stateOk) {
        const mini_json::Value* health = state.find("health");
        if (health && health->type == mini_json::Value::Type::Array) {
            for (const auto& h : health->array) {
                if (h.type != mini_json::Value::Type::Object) continue;
                std::string name = jstr(&h, "name");
                bool ok = jbool(&h, "ok", true);
                bool known = jbool(&h, "known", false);
                std::string detail = jstr(&h, "detail");
                if (name == "File auditing") {
                    if (fileAuditDone) continue;
                    int live = queryFileAudit();
                    if (live == 0) {
                        add(L_OK, L"File auditing", L"On. Windows logs file reads, so ABA can detect them.");
                    } else if (live == 1) {
                        add(L_PROB, L"File auditing", L"Off. ABA cannot detect reads.", L"Run: aba doctor --fix");
                    } else {
                        std::string masked = maskText(detail, snap.secrets);
                        bool safe = masked.find('\\') == std::string::npos && masked.find('/') == std::string::npos;
                        add(ok ? L_OK : L_PROB, L"File auditing",
                            ok ? u8to16(safe && !masked.empty() ? masked : "On.")
                               : L"Off. ABA cannot detect reads.");
                    }
                    fileAuditDone = true;
                    continue;
                }
                std::string masked = maskText(detail, snap.secrets);
                bool safe = masked.find('\\') == std::string::npos && masked.find('/') == std::string::npos;
                std::wstring d;
                int level;
                if (ok) {
                    level = L_OK;
                    d = u8to16(safe && !masked.empty() && masked.size() <= 90 ? masked : "OK.");
                } else if (known) {
                    level = L_NOTE;
                    d = L"Known: you marked this as OK for you.";
                } else {
                    level = (name == "Watching baits") ? L_PROB : L_WARN;
                    d = u8to16(safe && !masked.empty() && masked.size() <= 90 ? masked : "Needs attention.");
                }
                std::wstring fix = (level == L_PROB || level == L_WARN) ? L"Run: aba doctor --fix" : L"";
                add(level, u8to16(maskText(name, snap.secrets).empty() ? std::string("Health") : maskText(name, snap.secrets)), d, fix);
            }
        }
    }
    if (!fileAuditDone) {
        int live = queryFileAudit();
        if (live == 0) {
            add(L_OK, L"File auditing", L"On. Windows logs file reads, so ABA can detect them.");
        } else if (live == 1) {
            add(L_PROB, L"File auditing", L"Off. ABA cannot detect reads.", L"Run: aba doctor --fix");
        } else {
            add(L_NOTE, L"File auditing", L"Could not ask Windows for this setting.");
        }
    }

    // --- Baits (counts only)
    if (stateOk || pubOk) {
        int active = 0, healthy = 0, missing = 0, retired = 0;
        if (stateOk) {
            const mini_json::Value* baits = state.find("baits");
            if (baits && baits->type == mini_json::Value::Type::Object) {
                for (const auto& kv : baits->object) {
                    const mini_json::Value& b = kv.second;
                    if (b.type != mini_json::Value::Type::Object) continue;
                    std::string status = jstr(&b, "status");
                    if (status == "retired") {
                        ++retired;
                        continue;
                    }
                    ++active;
                    if (status == "ok") ++healthy;
                    const mini_json::Value* files = b.find("files");
                    if (files && files->type == mini_json::Value::Type::Array) {
                        for (const auto& f : files->array) {
                            if (f.type != mini_json::Value::Type::Object) continue;
                            std::string path = jstr(&f, "path");
                            if (!path.empty() && !fileExists(u8to16(path))) ++missing;
                        }
                    }
                }
            }
        } else if (pubOk) {
            active = (int)jint(&pub, "baits", 0);
            healthy = (int)jint(&pub, "baitsHealthy", 0);
        }
        int armed = -1;
        if (pubOk) {
            const mini_json::Value* a = pub.find("baitsArmed");
            if (a && a->type == mini_json::Value::Type::Number) armed = (int)a->asInt(0);
        }
        if (active == 0) {
            add(L_WARN, L"Baits", L"No active baits. ABA has nothing to watch.",
                L"Run: aba doctor --fix");
        } else if (missing > 0) {
            add(L_WARN, L"Baits",
                u8to16(std::to_string(active) + " active, " + std::to_string(missing) +
                       " file(s) missing (ABA restores them every 5 minutes)."),
                L"Run: aba doctor --fix");
        } else {
            std::wstring d = u8to16(std::to_string(active) + " active bait(s), " +
                                    std::to_string(healthy) + " healthy, no files missing.");
            if (armed >= 0) d += L" " + u8to16(std::to_string(armed) + " watched right now.");
            add(L_OK, L"Baits", d);
        }
    } else {
        add(L_NOTE, L"Baits", L"The bait list could not be read (run ABA Doctor as administrator).");
    }

    // --- Alerts (counts and latest time only)
    {
        long long total = -1, open = -1;
        bool latestTest = false, latestOpen = false, haveLatest = false;
        FILETIME latest{};
        if (pubOk) {
            total = jint(&pub, "alerts", 0);
            open = jint(&pub, "openAlerts", 0);
            const mini_json::Value* lt = pub.find("latest");
            if (lt && lt->type == mini_json::Value::Type::Object) {
                std::string t = jstr(lt, "time");
                if (parseIsoUtc(t, latest)) {
                    haveLatest = true;
                    latestTest = jbool(lt, "test", false);
                    latestOpen = jbool(lt, "open", false);
                }
            }
        }
        if (total < 0) total = countAlertsFiles(dataDir + L"\\alerts");
        std::wstring d = u8to16(std::to_string(total) + " alert(s) in history");
        if (open >= 0) d += u8to16(std::string(", ") + std::to_string(open) + " open");
        d += L".";
        if (haveLatest) {
            d += L" Latest: " + u8to16(formatLocal(latest)) + (latestTest ? L" (test)." : L" (real).");
        }
        if (open > 0) {
            add(L_WARN, L"Alerts", d, L"Open the ABA app to answer the open alert(s).");
        } else {
            add(L_OK, L"Alerts", d);
        }
    }

    // --- Frozen, blocked, network isolation (counts only)
    if (stateOk) {
        const mini_json::Value* frozen = state.find("frozen");
        const mini_json::Value* blocked = state.find("blocked");
        const mini_json::Value* iso = state.find("isolation");
        int frozenN = (frozen && frozen->type == mini_json::Value::Type::Array) ? (int)frozen->array.size() : 0;
        int blockedN = (blocked && blocked->type == mini_json::Value::Type::Array) ? (int)blocked->array.size() : 0;
        if (frozenN > 0) {
            add(L_PROB, L"Frozen programs",
                u8to16(std::to_string(frozenN) + " program(s) are frozen now."),
                L"Open the ABA app to answer the alert.");
        } else {
            add(L_OK, L"Frozen programs", L"No program is frozen.");
        }
        if (blockedN > 0) {
            add(L_WARN, L"Blocked programs",
                u8to16(std::to_string(blockedN) + " program(s) are blocked from running."),
                L"Open the ABA app to answer.");
        }
        if (iso && iso->type == mini_json::Value::Type::Object) {
            FILETIME since{};
            std::wstring d = L"This PC's network is isolated";
            if (parseIsoUtc(jstr(iso, "since"), since)) d += L" since " + u8to16(formatLocal(since));
            d += L".";
            add(L_PROB, L"Network", d, L"Open the ABA app to end the isolation.");
        }
    }

    // --- Stalls (summary only)
    if (stateOk) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        FILETIME started{};
        bool haveStart = parseIsoUtc(jstr(&state, "serviceStarted"), started);
        int sinceC = 0, sinceS = 0, sinceU = 0, weekC = 0, weekS = 0, weekU = 0;
        const mini_json::Value* stalls = state.find("stalls");
        if (stalls && stalls->type == mini_json::Value::Type::Array) {
            for (const auto& s : stalls->array) {
                if (s.type != mini_json::Value::Type::Object) continue;
                FILETIME at{};
                if (!parseIsoUtc(jstr(&s, "at"), at)) continue;
                std::string paused = jstr(&s, "paused");
                long long age = ((long long)fileTimeToU64(now) - (long long)fileTimeToU64(at)) / 10000000LL;
                bool inWeek = age < 7LL * 24 * 3600 && age > -300;
                bool afterStart = haveStart && fileTimeToU64(at) >= fileTimeToU64(started);
                int* week = paused == "computer" ? &weekC : paused == "service" ? &weekS : &weekU;
                int* since = paused == "computer" ? &sinceC : paused == "service" ? &sinceS : &sinceU;
                if (inWeek) ++*week;
                if (afterStart) ++*since;
            }
        }
        auto say = [](int c, int s, int u) -> std::string {
            int n = c + s + u;
            if (n == 0) return "none";
            std::string out = std::to_string(n) + " (";
            bool first = true;
            auto part = [&](int v, const char* one, const char* many) {
                if (!v) return;
                if (!first) out += ", ";
                first = false;
                out += std::to_string(v) + " " + (v == 1 ? one : many);
            };
            part(c, "whole-computer pause", "whole-computer pauses");
            part(s, "pause of ABA's service alone", "pauses of ABA's service alone");
            part(u, "can't tell what paused", "can't tell what paused");
            out += ")";
            return out;
        };
        std::string summary = "since the service started " + say(sinceC, sinceS, sinceU) + "; in the last 7 days " +
                              say(weekC, weekS, weekU);
        // Late-woken bait guards.
        int lwSince = 0, lwWeek = 0;
        const mini_json::Value* lw = state.find("lateWakes");
        if (lw && lw->type == mini_json::Value::Type::Array) {
            for (const auto& s : lw->array) {
                if (s.type != mini_json::Value::Type::Object) continue;
                FILETIME at{};
                if (!parseIsoUtc(jstr(&s, "at"), at)) continue;
                long long age = ((long long)fileTimeToU64(now) - (long long)fileTimeToU64(at)) / 10000000LL;
                if (age < 7LL * 24 * 3600 && age > -300) ++lwWeek;
                if (haveStart && fileTimeToU64(at) >= fileTimeToU64(started)) ++lwSince;
            }
        }
        if (lwWeek > 0) {
            summary += "; bait guards that woke late: " + std::to_string(lwSince) + " since the service started, " +
                       std::to_string(lwWeek) + " in the last 7 days";
        }
        bool any = (sinceC + sinceS + sinceU + weekC + weekS + weekU + lwWeek) > 0;
        add(any ? L_NOTE : L_OK, L"Stalls",
            L"Times the service could not run. " + u8to16(summary) + L".");
    }

    // --- Stall watch (testers' setting)
    if (cfgOk) {
        if (jbool(&cfg, "stallWatch", false)) {
            add(L_NOTE, L"Stall watch",
                L"On. A small ABA helper writes a file when the service stalls (a testers' setting).");
        } else {
            add(L_OK, L"Stall watch", L"Off (the normal setting).");
        }
    }

    // --- Smart App Control / S mode
    {
        unsigned long long sac = 0, sku = 0;
        bool haveSac = regCiValue(L"VerifiedAndReputablePolicyState", sac);
        bool smode = regCiValue(L"SkuPolicyRequired", sku) && sku == 1;
        if (smode) {
            add(L_PROB, L"S mode",
                L"Windows runs in S mode, which runs only Microsoft Store apps. ABA cannot run here.");
        } else if (haveSac && sac == 1 && !running) {
            add(L_PROB, L"Smart App Control",
                L"On. It blocks programs that are not signed, and ABA is not signed. This is likely why the service is not running.");
        } else if (haveSac && sac == 1) {
            add(L_WARN, L"Smart App Control",
                L"On. It let ABA run so far, but it may block an ABA update it does not know yet.");
        } else if (haveSac && sac == 2) {
            add(L_NOTE, L"Smart App Control",
                L"Windows is still deciding whether to switch it on. If it does, it may block ABA.");
        } else {
            add(L_OK, L"Smart App Control", L"Off, or not present on this Windows.");
        }
    }

    // --- Sync and backup software (count only, no names)
    if (cfgOk && installed) {
        int sync = countSyncToolsRunning();
        if (sync > 0) {
            add(L_NOTE, L"Sync and backup software",
                L"Sync or backup software is running (names hidden). It may read baits. If it does, answer \\"It's mine\\" in the ABA app.");
        } else {
            add(L_OK, L"Sync and backup software", L"None of the known sync or backup programs is running.");
        }
    }
}

// ---------------------------------------------------------------- GUI

static const UINT WM_APP_DONE = WM_APP + 1;
static const int IDC_RUN = 101;
static const int IDC_COPY = 102;

static const COLORREF C_BG = RGB(15, 20, 27);
static const COLORREF C_CARD = RGB(21, 28, 38);
static const COLORREF C_LINE = RGB(34, 44, 60);
static const COLORREF C_TEXT = RGB(232, 238, 246);
static const COLORREF C_MUTED = RGB(138, 152, 172);
static const COLORREF C_ACCENT = RGB(59, 130, 246);
static const COLORREF C_ACCENT_HOVER = RGB(77, 146, 255);
static const COLORREF C_ACCENT_DOWN = RGB(37, 99, 235);
static const COLORREF C_FIX = RGB(147, 197, 253);

struct UI {
    HWND hwnd = nullptr;
    HWND runBtn = nullptr;
    HWND copyBtn = nullptr;
    HFONT fTitle = nullptr;
    HFONT fSub = nullptr;
    HFONT fLabel = nullptr;
    HFONT fStatus = nullptr;
    HFONT fBtn = nullptr;
    HFONT fCardTitle = nullptr;
    bool hoverRun = false;
    bool hoverCopy = false;
    WNDPROC runProc = nullptr;
    WNDPROC copyProc = nullptr;
    double scale = 1.0;
    Snapshot snap;
    int scrollY = 0;
    int contentH = 0;
    std::string generated;
};

static UI g;

static HFONT makeFont(int pt, int weight, const wchar_t* face, int dpi) {
    return CreateFontW(-MulDiv(pt, dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

static int cardHeightPx(const Check& c) {
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };
    return c.fix.empty() ? S(64) : S(84);
}

static int listTopPx() {
    return (int)(142 * g.scale + 0.5);
}

static int buttonsY() {
    RECT rc{};
    if (g.hwnd) GetClientRect(g.hwnd, &rc);
    return rc.bottom - (int)(24 * g.scale + 0.5) - (int)(38 * g.scale + 0.5);
}

static int viewHeightPx() {
    return std::max(0, buttonsY() - (int)(14 * g.scale + 0.5) - listTopPx());
}

static void updateScrollbar() {
    if (!g.hwnd) return;
    int S = (int)(10 * g.scale + 0.5);
    int gap = S;
    int total = S;
    for (const Check& c : g.snap.checks) total += cardHeightPx(c) + gap;
    g.contentH = total;
    int view = viewHeightPx();
    int maxScroll = std::max(0, g.contentH - view);
    if (g.scrollY > maxScroll) g.scrollY = maxScroll;
    if (g.scrollY < 0) g.scrollY = 0;
    SCROLLINFO si{};
    si.cbSize = sizeof si;
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = maxScroll > 0 ? g.contentH - 1 : 0;
    si.nPage = (UINT)std::max(1, view);
    si.nPos = g.scrollY;
    SetScrollInfo(g.hwnd, SB_VERT, &si, TRUE);
}

static void layoutControls() {
    if (!g.hwnd) return;
    RECT rc{};
    GetClientRect(g.hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };
    int m = S(24);
    int bh = S(38), bw = S(178), cw = S(160);
    int btnY = H - m - bh;
    MoveWindow(g.runBtn, W - m - bw, btnY, bw, bh, TRUE);
    MoveWindow(g.copyBtn, W - m - bw - S(10) - cw, btnY, cw, bh, TRUE);
    updateScrollbar();
    InvalidateRect(g.hwnd, nullptr, FALSE);
}

static std::wstring reportText() {
    auto levelName = [](int l) -> const wchar_t* {
        switch (l) {
            case L_OK: return L"OK";
            case L_NOTE: return L"NOTE";
            case L_WARN: return L"WARNING";
            default: return L"PROBLEM";
        }
    };
    std::wstring out = L"ABA Doctor - safe report\r\n";
    out += L"Generated: " + u8to16(g.generated) + L"\r\n";
    out += L"Overall: ";
    switch (g.snap.overall) {
        case L_PROB: out += L"problems found\r\n"; break;
        case L_WARN: out += L"needs attention\r\n"; break;
        case L_NOTE: out += L"protected, with notes\r\n"; break;
        default: out += L"protected\r\n"; break;
    }
    out += L"Private details are hidden: user names, account IDs, file paths, program names, alert contents.\r\n\r\n";
    for (const Check& c : g.snap.checks) {
        out += L"[";
        out += levelName(c.level);
        out += L"] ";
        out += c.name;
        out += L" - ";
        out += c.detail;
        out += L"\r\n";
        if (!c.fix.empty()) out += L"    Fix: " + c.fix + L"\r\n";
    }
    return out;
}

static void copyReportToClipboard() {
    std::wstring text = reportText();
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

static void runAndShow() {
    g.generated = formatLocal(FILETIME{});
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    g.generated = formatLocal(now);
    runChecks(g.snap);
    g.scrollY = 0;
    updateScrollbar();
    InvalidateRect(g.hwnd, nullptr, FALSE);
}

static LRESULT CALLBACK hoverProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam) {
    bool primary = (h == g.runBtn);
    WNDPROC old = primary ? g.runProc : g.copyProc;
    if (msg == WM_MOUSEMOVE) {
        bool& hv = primary ? g.hoverRun : g.hoverCopy;
        if (!hv) {
            hv = true;
            TRACKMOUSEEVENT tme{sizeof tme, TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            InvalidateRect(h, nullptr, TRUE);
        }
    } else if (msg == WM_MOUSELEAVE) {
        bool& hv = primary ? g.hoverRun : g.hoverCopy;
        if (hv) {
            hv = false;
            InvalidateRect(h, nullptr, TRUE);
        }
    } else if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old);
    }
    return CallWindowProcW(old, h, msg, wParam, lParam);
}

static void paintWindow(HWND hwnd, HDC dc) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    if (rc.right <= 0 || rc.bottom <= 0) return;
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };

    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
    HGDIOBJ oldBmp = SelectObject(mem, bmp);
    int saved = SaveDC(mem);
    HGDIOBJ trash[64];
    int ntrash = 0;

    HBRUSH bg = CreateSolidBrush(C_BG);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);

    int m = S(24);

    // App icon: rounded blue tile with a white cross (doctor).
    RECT ico{m, S(20), m + S(44), S(64)};
    HBRUSH ab = CreateSolidBrush(C_ACCENT);
    HPEN ap = CreatePen(PS_SOLID, 1, C_ACCENT);
    SelectObject(mem, ab);
    SelectObject(mem, ap);
    RoundRect(mem, ico.left, ico.top, ico.right, ico.bottom, S(12), S(12));
    SelectObject(mem, GetStockObject(NULL_PEN));
    HPEN cpen = CreatePen(PS_SOLID, S(3), RGB(255, 255, 255));
    SelectObject(mem, cpen);
    int cx = m + S(22), cy = S(42);
    MoveToEx(mem, cx - S(9), cy, nullptr);
    LineTo(mem, cx + S(10), cy);
    MoveToEx(mem, cx, cy - S(9), nullptr);
    LineTo(mem, cx, cy + S(10));
    trash[ntrash++] = cpen;
    trash[ntrash++] = ap;
    trash[ntrash++] = ab;

    SetBkMode(mem, TRANSPARENT);

    // Title and subtitle.
    SelectObject(mem, g.fTitle);
    SetTextColor(mem, C_TEXT);
    RECT tr{m + S(58), S(12), rc.right - m, S(46)};
    DrawTextW(mem, L"ABA Doctor", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(mem, g.fSub);
    SetTextColor(mem, C_MUTED);
    RECT sr{m + S(58), S(46), rc.right - m, S(68)};
    DrawTextW(mem, L"Checks ABA's protection on this PC. Private details are hidden.", -1, &sr,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Overall status pill.
    RECT pill{m, S(80), rc.right - m, S(116)};
    COLORREF pbg, pfg, pdot;
    const wchar_t* pillText = L"";
    int probs = 0, warns = 0, notes = 0;
    for (const Check& c : g.snap.checks) {
        if (c.level == L_PROB) ++probs;
        else if (c.level == L_WARN) ++warns;
        else if (c.level == L_NOTE) ++notes;
    }
    static std::wstring pillStore;
    switch (g.snap.overall) {
        case L_PROB:
            pbg = RGB(45, 22, 22); pfg = RGB(248, 113, 113); pdot = RGB(239, 68, 68);
            pillStore = u8to16(std::to_string(probs) + " problem(s) found: ABA may not protect this PC.");
            break;
        case L_WARN:
            pbg = RGB(42, 35, 21); pfg = RGB(245, 185, 66); pdot = RGB(245, 185, 66);
            pillStore = u8to16(std::to_string(warns) + " warning(s): ABA needs attention.");
            break;
        case L_NOTE:
            pbg = RGB(18, 42, 29); pfg = RGB(74, 222, 128); pdot = RGB(34, 197, 94);
            pillStore = u8to16(std::to_string(notes) + " note(s): ABA is protected, with notes.");
            break;
        default:
            pbg = RGB(18, 42, 29); pfg = RGB(74, 222, 128); pdot = RGB(34, 197, 94);
            pillStore = L"Protected: all checks passed.";
            break;
    }
    pillText = pillStore.c_str();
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
    DrawTextW(mem, pillText, -1, &str, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Divider under the header.
    HPEN dp = CreatePen(PS_SOLID, 1, C_LINE);
    SelectObject(mem, dp);
    MoveToEx(mem, m, S(130), nullptr);
    LineTo(mem, rc.right - m, S(130));
    trash[ntrash++] = dp;

    // Cards (clipped to the list area, scrolled by g.scrollY).
    int top = listTopPx();
    int viewH = viewHeightPx();
    int savedList = SaveDC(mem);
    IntersectClipRect(mem, 0, top, rc.right, top + viewH);
    int y = top - g.scrollY;
    int gap = S(10);
    for (const Check& c : g.snap.checks) {
        int ch = cardHeightPx(c);
        if (y + ch >= top && y <= top + viewH) {
            RECT cr{m, y, rc.right - m, y + ch};
            COLORREF dot = c.level == L_OK ? RGB(34, 197, 94)
                          : c.level == L_NOTE ? RGB(96, 165, 250)
                          : c.level == L_WARN ? RGB(245, 185, 66)
                                              : RGB(239, 68, 68);
            HBRUSH cb = CreateSolidBrush(C_CARD);
            HPEN cp = CreatePen(PS_SOLID, 1, C_LINE);
            SelectObject(mem, cb);
            SelectObject(mem, cp);
            RoundRect(mem, cr.left, cr.top, cr.right, cr.bottom, S(10), S(10));
            SelectObject(mem, GetStockObject(NULL_PEN));
            HBRUSH dotb = CreateSolidBrush(dot);
            SelectObject(mem, dotb);
            int dx = cr.left + S(20);
            int dy = cr.top + S(20);
            Ellipse(mem, dx - S(6), dy - S(6), dx + S(6), dy + S(6));
            SelectObject(mem, GetStockObject(NULL_BRUSH));
            DeleteObject(dotb);
            DeleteObject(cp);
            DeleteObject(cb);

            int tx = cr.left + S(40);
            int rx = cr.right - S(16);
            SelectObject(mem, g.fCardTitle);
            SetTextColor(mem, C_TEXT);
            RECT nr{tx, cr.top + S(8), rx, cr.top + S(30)};
            DrawTextW(mem, c.name.c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(mem, g.fSub);
            SetTextColor(mem, C_MUTED);
            RECT dr{tx, cr.top + S(30), rx, cr.top + S(52)};
            DrawTextW(mem, c.detail.c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (!c.fix.empty()) {
                SetTextColor(mem, C_FIX);
                RECT fr{tx, cr.top + S(52), rx, cr.top + S(74)};
                DrawTextW(mem, c.fix.c_str(), -1, &fr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
        }
        y += ch + gap;
    }
    if (g.snap.checks.empty()) {
        SelectObject(mem, g.fSub);
        SetTextColor(mem, C_MUTED);
        RECT er{m, top + S(10), rc.right - m, top + S(40)};
        DrawTextW(mem, L"No checks ran yet. Click Run checks again.", -1, &er,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }
    RestoreDC(mem, savedList);

    // Footer hint above the buttons.
    SelectObject(mem, g.fLabel);
    SetTextColor(mem, C_MUTED);
    RECT fr{m, buttonsY() - S(24), rc.right - m, buttonsY() - S(6)};
    DrawTextW(mem, L"Hidden: user name, account ID, file paths, program names, alert contents. Safe to share.",
              -1, &fr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    RestoreDC(mem, saved);
    for (int i = 0; i < ntrash; ++i) DeleteObject(trash[i]);
    BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

static void drawOwnerButton(const DRAWITEMSTRUCT* dis) {
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };
    bool primary = (dis->CtlID == IDC_RUN);
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool hover = primary ? g.hoverRun : g.hoverCopy;

    COLORREF fill, text, border;
    if (primary) {
        fill = disabled ? RGB(37, 58, 92) : pressed ? C_ACCENT_DOWN : hover ? C_ACCENT_HOVER : C_ACCENT;
        text = disabled ? RGB(147, 164, 188) : RGB(255, 255, 255);
        border = fill;
    } else {
        fill = disabled ? RGB(18, 24, 34) : pressed ? RGB(30, 41, 59) : hover ? RGB(26, 35, 49) : RGB(20, 27, 38);
        text = disabled ? RGB(100, 116, 139) : RGB(203, 213, 225);
        border = disabled ? RGB(34, 44, 60) : RGB(60, 75, 98);
    }

    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(dis->hDC, b);
    HGDIOBJ op = SelectObject(dis->hDC, p);
    RoundRect(dis->hDC, dis->rcItem.left, dis->rcItem.top, dis->rcItem.right, dis->rcItem.bottom,
              S(10), S(10));
    SelectObject(dis->hDC, op);
    SelectObject(dis->hDC, ob);
    DeleteObject(p);
    DeleteObject(b);

    wchar_t txt[64] = L"";
    GetWindowTextW(dis->hwndItem, txt, 64);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, text);
    HGDIOBJ of = SelectObject(dis->hDC, g.fBtn);
    RECT r = dis->rcItem;
    DrawTextW(dis->hDC, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dis->hDC, of);

    if ((dis->itemState & ODS_FOCUS) && !disabled) {
        RECT f = dis->rcItem;
        InflateRect(&f, -S(4), -S(4));
        HPEN fp = CreatePen(PS_SOLID, 1, primary ? RGB(147, 197, 253) : C_ACCENT);
        HGDIOBJ ofp = SelectObject(dis->hDC, fp);
        HGDIOBJ onb = SelectObject(dis->hDC, GetStockObject(NULL_BRUSH));
        RoundRect(dis->hDC, f.left, f.top, f.right, f.bottom, S(7), S(7));
        SelectObject(dis->hDC, onb);
        SelectObject(dis->hDC, ofp);
        DeleteObject(fp);
    }
}

static void scrollBy(int delta) {
    int old = g.scrollY;
    g.scrollY += delta;
    updateScrollbar();
    if (g.scrollY != old) InvalidateRect(g.hwnd, nullptr, FALSE);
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
            g.fLabel = makeFont(8, FW_NORMAL, L"Segoe UI", dpi);
            g.fStatus = makeFont(11, 600, L"Segoe UI", dpi);
            g.fBtn = makeFont(10, 600, L"Segoe UI", dpi);
            g.fCardTitle = makeFont(11, 600, L"Segoe UI", dpi);

            HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
            g.runBtn = CreateWindowExW(0, L"BUTTON", L"Run checks again",
                                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                       0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_RUN, inst, nullptr);
            g.copyBtn = CreateWindowExW(0, L"BUTTON", L"Copy safe report",
                                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                        0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_COPY, inst, nullptr);

            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, 20, &dark, sizeof dark);
            SetWindowTheme(hwnd, L"DarkMode_Explorer", nullptr);

            g.runProc = (WNDPROC)SetWindowLongPtrW(g.runBtn, GWLP_WNDPROC, (LONG_PTR)hoverProc);
            g.copyProc = (WNDPROC)SetWindowLongPtrW(g.copyBtn, GWLP_WNDPROC, (LONG_PTR)hoverProc);

            runAndShow();
            return 0;
        }
        case WM_SIZE:
            layoutControls();
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(hwnd, &ps);
            paintWindow(hwnd, dc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_MOUSEWHEEL: {
            int delta = GET_WHEEL_DELTA_WPARAM(wParam);
            int lines = delta / WHEEL_DELTA;
            if (lines == 0) lines = delta > 0 ? 1 : -1;
            scrollBy(-lines * (int)(70 * g.scale + 0.5));
            return 0;
        }
        case WM_VSCROLL: {
            SCROLLINFO si{};
            si.cbSize = sizeof si;
            si.fMask = SIF_ALL;
            GetScrollInfo(hwnd, SB_VERT, &si);
            int pos = g.scrollY;
            switch (LOWORD(wParam)) {
                case SB_LINEUP: pos -= (int)(40 * g.scale + 0.5); break;
                case SB_LINEDOWN: pos += (int)(40 * g.scale + 0.5); break;
                case SB_PAGEUP: pos -= viewHeightPx(); break;
                case SB_PAGEDOWN: pos += viewHeightPx(); break;
                case SB_THUMBTRACK: pos = si.nTrackPos; break;
                case SB_THUMBPOSITION: pos = si.nTrackPos; break;
                case SB_TOP: pos = 0; break;
                case SB_BOTTOM: pos = g.contentH; break;
                default: break;
            }
            g.scrollY = pos;
            scrollBy(0);
            return 0;
        }
        case WM_DRAWITEM: {
            const DRAWITEMSTRUCT* dis = (const DRAWITEMSTRUCT*)lParam;
            if (dis && (dis->CtlID == IDC_RUN || dis->CtlID == IDC_COPY)) {
                drawOwnerButton(dis);
                return TRUE;
            }
            break;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_RUN && HIWORD(wParam) == BN_CLICKED) {
                runAndShow();
            } else if (id == IDC_COPY && HIWORD(wParam) == BN_CLICKED) {
                copyReportToClipboard();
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
    wc.lpszClassName = L"AbaDoctorWindow";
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
    RECT rc{0, 0, (LONG)(900 * s + 0.5), (LONG)(700 * s + 0.5)};
    AdjustWindowRectEx(&rc, style, FALSE, 0);

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - w) / 2;
    int y = work.top + ((work.bottom - work.top) - h) / 2;
    if (x < work.left) x = work.left;
    if (y < work.top) y = work.top;

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"ABA Doctor", style,
                                x, y, w, h, nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;

    ShowWindow(hwnd, showCmd ? showCmd : SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    SetFocus(g.runBtn);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
