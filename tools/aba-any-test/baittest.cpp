// ABA Any Test - runs one harmless bait test on this PC and shows the ABA
// alert details and findings for it. Win32 GUI, no dependencies beyond the
// C++ standard library and Windows.
//
// It does the same thing as `aba test`, without calling the aba command:
//   1. With administrator rights: picks a planted bait from state.json (status
//      ok, file with audit on). Without administrator rights: the bait is
//      picked by hand with the Select bait button.
//   2. Copies itself to Temp as "aba-external test <random numbers>.exe".
//   3. Starts that copy with --aba-external-reader: it waits 2 s, opens the
//      bait with an attribute-only handle, then opens it for reading with
//      FILE_COMPLETE_IF_OPLOCKED and reads it. That is the ghost-open bypass:
//      ABA's instant guard does not pause the open and does not name the
//      reader as the opener. The copy then stays alive and writes a report.
//   4. With administrator rights: writes pending-test.json for that copy (PID,
//      exact process start FILETIME, bait path, start time) so ABA marks the
//      alert as a test.
//   5. Waits for the alert (from the Security 4663 audit log, a short time
//      after the read) and shows its details, actions and autopsy (what ABA
//      found while the program was frozen). Without administrator rights the
//      alert files cannot be read, so those details are not shown.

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
#include <commdlg.h>

#include <algorithm>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "json.hpp"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "comdlg32.lib")

// ---------------------------------------------------------------- helpers

static std::wstring u8to16(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

static std::string u16to8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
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

static bool writeFileBytes(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    BOOL ok = data.empty() ? TRUE : WriteFile(h, data.data(), (DWORD)data.size(), &put, nullptr);
    if (!CloseHandle(h)) ok = FALSE;
    return ok && put == (DWORD)data.size();
}

static bool deleteFile(const std::wstring& path) {
    return DeleteFileW(path.c_str()) != FALSE;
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

static std::wstring tempDir() {
    wchar_t buf[MAX_PATH + 2];
    DWORD n = GetTempPathW(MAX_PATH + 1, buf);
    if (n == 0 || n > MAX_PATH) return L".\\";
    return std::wstring(buf, n);
}

static std::string lowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

static bool samePath(const std::string& a, const std::string& b) {
    return lowerAscii(a) == lowerAscii(b);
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

static std::string fileTimeToIso(const FILETIME& ft) {
    SYSTEMTIME st{};
    FileTimeToSystemTime(&ft, &st);
    unsigned long long frac = fileTimeToU64(ft) % 10000000ULL;
    char buf[80];
    snprintf(buf, sizeof buf, "%04u-%02u-%02uT%02u:%02u:%02u.%07lluZ",
             (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond, frac);
    return std::string(buf);
}

static std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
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
                    snprintf(buf, sizeof buf, "\\u%04x", (unsigned)c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

static std::wstring selfExePath() {
    wchar_t buf[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof buf / sizeof buf[0]));
    if (n == 0 || n >= sizeof buf / sizeof buf[0]) return std::wstring();
    return std::wstring(buf, n);
}

// 16 random decimal digits from a new GUID.
static std::wstring randomNumbers() {
    GUID guid{};
    if (FAILED(CoCreateGuid(&guid))) {
        LARGE_INTEGER q{};
        QueryPerformanceCounter(&q);
        return std::to_wstring((unsigned long long)(q.QuadPart ^ GetTickCount64()));
    }
    std::wstring out;
    for (int i = 0; i < 16; ++i) {
        unsigned byte = guid.Data4[i % 8];
        unsigned word = (guid.Data1 >> ((i % 4) * 8)) & 0xFF;
        out += (wchar_t)(L'0' + (byte ^ word ^ (unsigned)(i * 3)) % 10);
    }
    return out;
}

// NT open helpers: CreateFile cannot ask for FILE_COMPLETE_IF_OPLOCKED, and
// the ghost-open path needs it.
typedef LONG NT_STATUS;
struct NT_USTR {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
};
struct NT_OBJA {
    ULONG Length;
    HANDLE RootDirectory;
    NT_USTR* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};
struct NT_IOSB {
    union {
        NT_STATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};
typedef NT_STATUS(NTAPI* NtCreateFileFn)(PHANDLE, ACCESS_MASK, NT_OBJA*, NT_IOSB*, PLARGE_INTEGER, ULONG,
                                         ULONG, ULONG, ULONG, PVOID, ULONG);

// ntOpen opens path with exact access and options. Returns INVALID_HANDLE_VALUE
// on failure and puts the NTSTATUS in status (when not null).
static HANDLE ntOpen(const std::wstring& path, DWORD access, DWORD options, NT_STATUS* status = nullptr) {
    static NtCreateFileFn ntCreateFile = nullptr;
    if (!ntCreateFile) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) ntCreateFile = (NtCreateFileFn)GetProcAddress(ntdll, "NtCreateFile");
    }
    if (!ntCreateFile) {
        if (status) *status = -1;
        return INVALID_HANDLE_VALUE;
    }
    std::wstring nt = L"\\??\\" + path;
    NT_USTR us{};
    us.Buffer = &nt[0];
    us.Length = (USHORT)(nt.size() * sizeof(wchar_t));
    us.MaximumLength = (USHORT)((nt.size() + 1) * sizeof(wchar_t));
    NT_OBJA oa{};
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40; // OBJ_CASE_INSENSITIVE
    NT_IOSB iosb{};
    HANDLE h = INVALID_HANDLE_VALUE;
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const DWORD opts = options | 0x40 /* FILE_NON_DIRECTORY_FILE */ | 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */;
    NT_STATUS st = ntCreateFile(&h, access | SYNCHRONIZE, &oa, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL, share,
                                1 /* FILE_OPEN */, opts, nullptr, 0);
    if (status) *status = st;
    if (st < 0 || h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    return h;
}

// Reader mode of the temp copy: wait, then read the bait the way the
// ghost-open bypass does. Keep an attribute-only handle open, then open the
// bait for reading with FILE_COMPLETE_IF_OPLOCKED so Windows does not pause
// the open. Read the bait, write a small report, stay alive.
static int runReader(const std::wstring& target) {
    Sleep(2000);

    std::wstring stageDir = tempDir() + L"aba-test-copy";
    std::wstring reportPath = stageDir + L"\\aba-test-result.txt";
    CreateDirectoryW(stageDir.c_str(), nullptr);
    DeleteFileW(reportPath.c_str());

    std::string rep;
    auto line = [&rep](const std::string& s) {
        rep += s;
        rep += "\r\n";
    };
    auto statusText = [](NT_STATUS st) {
        char buf[32];
        snprintf(buf, sizeof buf, "0x%08lX", (unsigned long)st);
        return std::string(buf);
    };

    // 1. An attribute-only handle. It reads no data, and ABA's guard sees this
    //    program as a holder of the file.
    NT_STATUS st = 0;
    HANDLE attr = ntOpen(target, 0x80 /* FILE_READ_ATTRIBUTES */, 0, &st);
    line(std::string("attribute handle: ") + (attr != INVALID_HANDLE_VALUE ? "opened" : ("failed, status " + statusText(st))));

    // 2. Let ABA's guard arm again while this program holds the file. Its
    //    "before" list then has this program's PID, so the guard will not
    //    treat it as a new holder afterwards.
    Sleep(600);

    // 3. Open for reading and ask Windows not to pause the open (ghost open).
    HANDLE rd = ntOpen(target, 0x1 /* FILE_READ_DATA */, 0x100 /* FILE_COMPLETE_IF_OPLOCKED */, &st);
    line(std::string("ghost read open: ") + (rd != INVALID_HANDLE_VALUE ? "opened" : ("failed, status " + statusText(st))));

    DWORD got = 0;
    bool readOk = false;
    unsigned long long fileSize = 0;
    char buf[512];
    if (rd != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(rd, &sz)) fileSize = (unsigned long long)sz.QuadPart;
        readOk = ReadFile(rd, buf, sizeof buf, &got, nullptr) != FALSE;
        CloseHandle(rd);
    }
    if (attr != INVALID_HANDLE_VALUE) CloseHandle(attr);

    line("reader read: " + std::to_string((unsigned long)got) + " bytes");
    line(std::string("read succeeded: ") + (readOk ? "yes" : "no"));

    // Show the start of what the reader got: the text of the bait.
    if (readOk && got > 0) {
        line("bait content (" + std::to_string(fileSize) + " bytes):");
        std::string cur;
        auto flush = [&]() {
            line("  " + cur);
            cur.clear();
        };
        for (DWORD i = 0; i < got; ++i) {
            unsigned char c = (unsigned char)buf[i];
            if (c == '\r') continue;
            if (c == '\n') {
                if (!cur.empty()) flush();
                continue;
            }
            if (c < 0x20 && c != '\t') c = '.';
            cur += (char)c;
        }
        if (!cur.empty()) flush();
        if (fileSize > got) line("  ... (shortened)");
    }
    writeFileBytes(reportPath, rep);

    Sleep(60000);
    return 0;
}

static std::string jstr(const mini_json::Value* o, const char* key) {
    if (!o) return std::string();
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::String ? v->string : std::string();
}

static long long jint(const mini_json::Value* o, const char* key, long long def = 0) {
    if (!o) return def;
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::Number ? v->asInt(def) : def;
}

static bool jbool(const mini_json::Value* o, const char* key, bool def = false) {
    if (!o) return def;
    const mini_json::Value* v = o->find(key);
    return v && v->type == mini_json::Value::Type::Bool ? v->boolean : def;
}

static void addLine(std::string& log, const std::string& s) {
    log += s;
    log += "\r\n";
}

// Pretty-prints a parsed JSON value with 2-space indent.
static void jsonPrettyInto(const mini_json::Value& v, int depth, std::string& out) {
    auto pad = [&](int d) { out.append((size_t)d * 2, ' '); };
    switch (v.type) {
        case mini_json::Value::Type::Null:
            out += "null";
            break;
        case mini_json::Value::Type::Bool:
            out += v.boolean ? "true" : "false";
            break;
        case mini_json::Value::Type::Number: {
            char buf[64];
            if (v.isInt) snprintf(buf, sizeof buf, "%lld", v.integer);
            else snprintf(buf, sizeof buf, "%.15g", v.number);
            out += buf;
            break;
        }
        case mini_json::Value::Type::String:
            out += "\"" + jsonEscape(v.string) + "\"";
            break;
        case mini_json::Value::Type::Array: {
            if (v.array.empty()) {
                out += "[]";
                break;
            }
            out += "[\n";
            for (size_t i = 0; i < v.array.size(); ++i) {
                pad(depth + 1);
                jsonPrettyInto(v.array[i], depth + 1, out);
                if (i + 1 < v.array.size()) out += ",";
                out += "\n";
            }
            pad(depth);
            out += "]";
            break;
        }
        case mini_json::Value::Type::Object: {
            if (v.object.empty()) {
                out += "{}";
                break;
            }
            out += "{\n";
            for (size_t i = 0; i < v.object.size(); ++i) {
                pad(depth + 1);
                out += "\"" + jsonEscape(v.object[i].first) + "\": ";
                jsonPrettyInto(v.object[i].second, depth + 1, out);
                if (i + 1 < v.object.size()) out += ",";
                out += "\n";
            }
            pad(depth);
            out += "}";
            break;
        }
    }
}

// ---------------------------------------------------------------- test worker

static const int STATUS_IDLE = 0;
static const int STATUS_RUN = 1;
static const int STATUS_PASS = 2;
static const int STATUS_FAIL = 3;

struct TestResult {
    bool passed = false;
    std::string log;
    std::wstring statusText;
    int statusKind = STATUS_IDLE;
};

struct AlertFile {
    std::wstring path;
    FILETIME mtime{};
};

static std::vector<AlertFile> listAlerts(const std::wstring& dir) {
    std::vector<AlertFile> out;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.json").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        AlertFile a;
        a.path = dir + L"\\" + fd.cFileName;
        a.mtime = fd.ftLastWriteTime;
        out.push_back(a);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(out.begin(), out.end(), [](const AlertFile& a, const AlertFile& b) {
        return CompareFileTime(&a.mtime, &b.mtime) > 0;
    });
    return out;
}

struct BaitChoice {
    int points = 0;
    std::string id;
    std::string path;
};

// Lists every bait `aba test` could use: status ok, a file with the audit rule
// on it. The best one (password baits first) is first in the list.
static bool collectBaits(const mini_json::Value& state, std::vector<BaitChoice>& out, std::string& why) {
    out.clear();
    const mini_json::Value* baits = state.find("baits");
    if (!baits || baits->type != mini_json::Value::Type::Object) {
        why = "state.json has no baits list";
        return false;
    }
    for (const auto& kv : baits->object) {
        const mini_json::Value& b = kv.second;
        if (b.type != mini_json::Value::Type::Object) continue;
        std::string status = jstr(&b, "status");
        if (!status.empty() && status != "ok") continue;
        std::string id = jstr(&b, "id");
        if (id.empty()) id = kv.first;
        int points = 0;
        if (id == "desktop-passwords") points += 3;
        else if (id == "documents-passwords") points += 2;
        else if (id == "home-passwords") points += 1;
        const mini_json::Value* files = b.find("files");
        if (!files || files->type != mini_json::Value::Type::Array) continue;
        for (const auto& f : files->array) {
            if (f.type != mini_json::Value::Type::Object) continue;
            bool audit = jbool(&f, "audit", false);
            std::string path = jstr(&f, "path");
            if (audit && !path.empty()) {
                BaitChoice c;
                c.points = points;
                c.id = id;
                c.path = path;
                out.push_back(c);
            }
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const BaitChoice& a, const BaitChoice& b) {
        if (a.points != b.points) return a.points > b.points;
        if (a.id != b.id) return a.id < b.id;
        return a.path < b.path;
    });
    if (out.empty()) {
        why = "no active bait with audit on was found";
        return false;
    }
    return true;
}

static TestResult runTest(const std::string& chosenTarget, bool dataAccessOk) {
    TestResult res;
    std::string& log = res.log;
    res.passed = false;

    std::wstring dataDir = programDataDir();
    addLine(log, "Data folder: " + u16to8(dataDir));

    const std::string& target = chosenTarget;
    if (target.empty()) {
        addLine(log, "FAIL: no bait was selected.");
        res.statusText = L"FAIL - select a bait first.";
        res.statusKind = STATUS_FAIL;
        return res;
    }
    addLine(log, "Bait selected: " + target);

    // Copy this program to Temp as "aba-external test <numbers>.exe" and run
    // that copy as the reader. It waits 2 s, opens the bait the ghost-open
    // way, reads it, then stays alive so ABA can still identify it when it
    // handles the read.
    std::wstring selfPath = selfExePath();
    std::wstring readerPath = tempDir() + L"aba-external test " + randomNumbers() + L".exe";
    if (selfPath.empty() || !CopyFileW(selfPath.c_str(), readerPath.c_str(), TRUE)) {
        addLine(log, "FAIL: cannot copy this program to " + u16to8(tempDir()));
        return res;
    }

    std::wstring cmdline = L"\"" + readerPath + L"\" --aba-external-reader \"" + u8to16(target) + L"\"";
    std::vector<wchar_t> mutableCmd(cmdline.begin(), cmdline.end());
    mutableCmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(readerPath.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        addLine(log, "FAIL: could not start the test copy (error " + std::to_string(GetLastError()) + ")");
        deleteFile(readerPath);
        return res;
    }

    auto finish = [&]() {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        deleteFile(readerPath);
    };

    addLine(log, "Reader: " + u16to8(readerPath) + ", pid " + std::to_string((unsigned long)pi.dwProcessId));

    std::wstring stageDir = tempDir() + L"aba-test-copy";
    std::wstring reportPath = stageDir + L"\\aba-test-result.txt";
    DeleteFileW(reportPath.c_str());

    FILETIME runStartFt{};
    GetSystemTimePreciseAsFileTime(&runStartFt);
    std::string sinceIso = fileTimeToIso(u64ToFileTime(fileTimeToU64(runStartFt) - 10000000ULL));

    std::wstring testFile = dataDir + L"\\pending-test.json";
    std::wstring alertsDir = dataDir + L"\\alerts";

    // Alert files already there before this run are not looked at.
    std::vector<std::string> oldAlerts;

    unsigned long long created = 0;
    {
        FILETIME cft{}, eft{}, kft{}, uft{};
        if (GetProcessTimes(pi.hProcess, &cft, &eft, &kft, &uft)) created = fileTimeToU64(cft);
    }

    if (dataAccessOk) {
        for (const AlertFile& f : listAlerts(alertsDir)) oldAlerts.push_back(lowerAscii(u16to8(f.path)));

        // Register the reader as the test process before it reads the bait,
        // so ABA marks the alert as a test.
        char pids[32];
        snprintf(pids, sizeof pids, "%lu", (unsigned long)pi.dwProcessId);
        if (created != 0) {
            std::string rec = "{\"pid\":" + std::string(pids) + ",\"nonce\":\"" + pids +
                              "\",\"since\":\"" + sinceIso + "\",\"created\":" + std::to_string(created) +
                              ",\"target\":\"" + jsonEscape(target) + "\"}";
            if (!writeFileBytes(testFile, rec))
                addLine(log, "Note: could not write pending-test.json (error " + std::to_string(GetLastError()) + ").");
        }
        addLine(log, "The reader is registered in pending-test.json, so ABA will mark the alert as a test.");
    } else {
        addLine(log, "Not running as administrator: the FileAccessMonitor folder cannot be read.");
        addLine(log, "pending-test.json cannot be written (ABA may mark the alert as a real alert),");
        addLine(log, "and alert files cannot be read, so the alert details and findings are not shown.");
    }

    addLine(log, "The reader holds an attribute-only handle on the bait, then opens it for reading with");
    addLine(log, "FILE_COMPLETE_IF_OPLOCKED. That is the ghost-open bypass: ABA's instant guard does not");
    addLine(log, "pause the open and does not name the reader as the opener. The read is not frozen first.");
    addLine(log, "Windows still writes the read to the Security log (4663), so ABA alerts a short time later.");

    // Wait for the read (about 2 s) and for ABA to alert about it (from the
    // Security 4663 audit log), up to 15 s. Without access to the alert
    // files, there is nothing to read: only the reader's report is shown.
    bool found = false;
    bool alertTest = false;
    std::string title, image, cmdLine, alertPath, alertTime, baitTime, baitAccess;
    long long alertPid = 0, alertCreated = 0;
    bool alertExited = false;
    std::wstring alertFile;
    mini_json::Value fullAlert;

    for (int attempt = 0; attempt < 30 && !found && dataAccessOk; ++attempt) {
        Sleep(500);
        std::vector<AlertFile> files = listAlerts(alertsDir);
        size_t checked = 0;
        for (const AlertFile& f : files) {
            if (++checked > 40) break;
            std::string key = lowerAscii(u16to8(f.path));
            if (std::find(oldAlerts.begin(), oldAlerts.end(), key) != oldAlerts.end()) continue;
            std::string text;
            if (!readFileBytes(f.path, text)) continue;
            mini_json::Value a;
            if (!mini_json::parse(text, a, nullptr)) continue;
            const mini_json::Value* proc = a.find("process");
            if (!proc || proc->type != mini_json::Value::Type::Object) continue;
            const mini_json::Value* baits = a.find("baits");
            if (!baits || baits->type != mini_json::Value::Type::Array) continue;
            std::string hitPath, hitTime, hitAccess;
            bool hit = false;
            for (const auto& h : baits->array) {
                if (h.type != mini_json::Value::Type::Object) continue;
                if (samePath(jstr(&h, "path"), target)) {
                    hitPath = jstr(&h, "path");
                    hitTime = jstr(&h, "time");
                    hitAccess = jstr(&h, "access");
                    hit = true;
                    break;
                }
            }
            if (!hit) continue;

            found = true;
            alertFile = f.path;
            fullAlert = a;
            alertPid = jint(proc, "pid", 0);
            alertCreated = jint(proc, "createTime", 0);
            alertExited = jbool(proc, "exited", false);
            image = jstr(proc, "image");
            cmdLine = jstr(proc, "commandLine");
            title = jstr(&a, "title");
            alertTest = jbool(&a, "test", false);
            alertTime = jstr(&a, "time");
            alertPath = hitPath;
            baitTime = hitTime;
            baitAccess = hitAccess;
            break;
        }
    }

    // ABA fills in "autopsy" (what it found while the process was frozen)
    // a moment after the alert goes out. Read the alert file again so the
    // window shows that too, including anything the program copied or sent.
    if (found && !alertFile.empty()) {
        Sleep(1500);
        std::string laterText;
        if (readFileBytes(alertFile, laterText)) {
            mini_json::Value later;
            if (mini_json::parse(laterText, later, nullptr)) {
                fullAlert = std::move(later);
            }
        }
    }

    if (!dataAccessOk) {
        // No alert files to read (not running as administrator): the log
        // already says so. The reader's report below shows what happened.
    } else if (!found) {
        addLine(log, "FAIL: no alert was found for the bait " + target + ".");
        addLine(log, "Check that the ABA service is running and the bait is still planted.");
    } else {
        addLine(log, "title   : " + title);
        addLine(log, "test    : " + std::string(alertTest ? "true" : "false"));
        addLine(log, "instant : " + std::string(jbool(&fullAlert, "instant", false) ? "yes (frozen in the open)" : "no (caught from the audit log)"));
        addLine(log, "pid     : alert=" + std::to_string(alertPid));
        addLine(log, "created : alert=" + std::to_string(alertCreated));
        addLine(log, "path    : alert=" + alertPath);
        addLine(log, "          bait =" + target + " match=yes");
        addLine(log, "time    : bait=" + baitTime + " | alert=" + alertTime);
        addLine(log, "process : image=" + image + " exited=" + (alertExited ? "true" : "false") +
                         " access=" + baitAccess);
        if (!cmdLine.empty()) addLine(log, "command : " + cmdLine);
        addLine(log, "alert   : " + u16to8(alertFile));

        // Actions: what ABA did (freeze, kill, ...).
        const mini_json::Value* actions = fullAlert.find("actions");
        if (actions && actions->type == mini_json::Value::Type::Array && !actions->array.empty()) {
            addLine(log, "actions :");
            for (const auto& act : actions->array) {
                if (act.type != mini_json::Value::Type::Object) continue;
                std::string line = "  " + jstr(&act, "action") + " ok=" + (jbool(&act, "ok") ? "true" : "false");
                std::string detail = jstr(&act, "detail");
                if (!detail.empty()) line += " - " + detail;
                addLine(log, line);
            }
        } else {
            addLine(log, "actions : none recorded yet");
        }

        // Findings: what ABA found out while the process was frozen (files it
        // opened, files it staged, what it sent, and so on).
        const mini_json::Value* autopsy = fullAlert.find("autopsy");
        addLine(log, "autopsy (what ABA found while it was frozen):");
        if (autopsy && autopsy->type == mini_json::Value::Type::Object) {
            std::string pretty;
            jsonPrettyInto(*autopsy, 1, pretty);
            addLine(log, pretty);
        } else {
            addLine(log, "  not filled in yet. Open the alert file above to see the latest copy.");
        }

        if (alertTest) {
            res.passed = true;
            addLine(log, "PASS: ABA marked the alert as a test.");
        } else {
            addLine(log, "FAIL: ABA marked the alert as an ordinary alert.");
        }
    }

    // Show the reader's report: whether the ghost open worked, and how much
    // of the bait the reader read.
    std::string report;
    for (int i = 0; i < 40; ++i) {
        report.clear();
        if (readFileBytes(reportPath, report) && report.find("reader read:") != std::string::npos) break;
        Sleep(250);
    }
    addLine(log, "Reader report (" + u16to8(reportPath) + "):");
    if (report.empty()) {
        addLine(log, "  no report from the reader");
        addLine(log, "  ABA's instant freeze may have held it in the open before it could read.");
    } else {
        size_t start = 0;
        while (start < report.size()) {
            size_t end = report.find("\r\n", start);
            if (end == std::string::npos) end = report.size();
            std::string lineText = report.substr(start, end - start);
            if (!lineText.empty()) addLine(log, "  " + lineText);
            start = end + 2;
        }
    }

    unsigned long long gotBytes = 0;
    size_t gotPos = report.find("reader read: ");
    if (gotPos != std::string::npos) gotBytes = strtoull(report.c_str() + gotPos + 13, nullptr, 10);

    if (dataAccessOk) {
        // Remove our own leftover record, if the service did not.
        std::string leftText;
        if (readFileBytes(testFile, leftText)) {
            mini_json::Value left;
            if (mini_json::parse(leftText, left, nullptr) &&
                jint(&left, "pid", -1) == (long long)pi.dwProcessId &&
                jint(&left, "created", -1) == (long long)created) {
                deleteFile(testFile);
            }
        }
        if (gotBytes > 0) {
            addLine(log, "The reader read " + std::to_string(gotBytes) + " bytes through the ghost open before ABA alerted.");
        }
        if (found && alertTest) {
            res.statusText = L"PASS - ABA marked the alert as a test.";
            res.statusKind = STATUS_PASS;
        } else if (found) {
            res.statusText = L"FAIL - ABA marked the alert as an ordinary alert.";
            res.statusKind = STATUS_FAIL;
        } else {
            res.statusText = L"FAIL - no alert was found for the bait.";
            res.statusKind = STATUS_FAIL;
        }
    } else {
        res.passed = gotBytes > 0;
        if (gotBytes > 0) {
            addLine(log, "The reader read " + std::to_string(gotBytes) + " bytes through the ghost open.");
            res.statusText = L"Finished without administrator. Run as administrator to see the alert details.";
        } else {
            addLine(log, "The reader did not report a completed read.");
            res.statusText = L"Finished without administrator. The reader did not finish the read.";
        }
        res.statusKind = STATUS_IDLE;
    }

    finish();
    return res;
}

// ---------------------------------------------------------------- GUI

static const UINT WM_APP_DONE = WM_APP + 1;
static const int IDC_RUN = 101;
static const int IDC_COPY = 102;
static const int IDC_STATUS = 103;
static const int IDC_LOG = 104;
static const int IDC_COMBO = 108;
static const int IDC_BROWSE = 109;

static const COLORREF C_BG = RGB(15, 20, 27);
static const COLORREF C_LINE = RGB(34, 44, 60);
static const COLORREF C_TEXT = RGB(232, 238, 246);
static const COLORREF C_MUTED = RGB(138, 152, 172);
static const COLORREF C_ACCENT = RGB(59, 130, 246);
static const COLORREF C_ACCENT_HOVER = RGB(77, 146, 255);
static const COLORREF C_ACCENT_DOWN = RGB(37, 99, 235);
static const COLORREF C_LOG_BG = RGB(10, 14, 20);
static const COLORREF C_LOG_TEXT = RGB(203, 213, 225);
static const COLORREF C_FIELD = RGB(21, 28, 38);

struct BaitItem {
    std::string text;
    std::string path;
};

struct UI {
    HWND hwnd = nullptr;
    HWND combo = nullptr;
    std::vector<BaitItem> choices;
    HWND log = nullptr;
    HWND runBtn = nullptr;
    HWND copyBtn = nullptr;
    HWND browseBtn = nullptr;
    bool dataAccess = false;      // can read and write the FileAccessMonitor folder
    std::wstring manualBait;      // bait chosen by hand (no administrator)
    HFONT fTitle = nullptr;
    HFONT fSub = nullptr;
    HFONT fLabel = nullptr;
    HFONT fStatus = nullptr;
    HFONT fLog = nullptr;
    HFONT fBtn = nullptr;
    HFONT fCombo = nullptr;
    HBRUSH logBrush = nullptr;
    int statusKind = STATUS_IDLE;
    std::wstring statusText = L"Ready. Pick a bait, then click Run test.";
    bool hoverRun = false;
    bool hoverCopy = false;
    bool hoverBrowse = false;
    WNDPROC runProc = nullptr;
    WNDPROC copyProc = nullptr;
    WNDPROC browseProc = nullptr;
    double scale = 1.0;
    bool running = false;
    std::thread worker;
};

static UI g;

static HFONT makeFont(int pt, int weight, const wchar_t* face, int dpi) {
    return CreateFontW(-MulDiv(pt, dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

static void setStatus(const wchar_t* text, int kind) {
    g.statusKind = kind;
    g.statusText = text;
    if (g.hwnd) InvalidateRect(g.hwnd, nullptr, FALSE);
}

static void layoutControls() {
    if (!g.hwnd || !g.log) return;
    RECT rc{};
    GetClientRect(g.hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };

    int m = S(24);
    int browseW = S(150), gap = S(10);
    MoveWindow(g.combo, m, S(132), W - 2 * m - browseW - gap, S(236), TRUE);
    if (g.browseBtn) MoveWindow(g.browseBtn, W - m - browseW, S(132), browseW, S(32), TRUE);

    int bh = S(38), bw = S(150), cw = S(118);
    int btnY = H - m - bh;
    int logTop = S(236);
    int logH = (btnY - S(16)) - logTop;
    if (logH < S(90)) logH = S(90);
    MoveWindow(g.log, m, logTop, W - 2 * m, logH, TRUE);

    int runX = W - m - bw;
    MoveWindow(g.runBtn, runX, btnY, bw, bh, TRUE);
    MoveWindow(g.copyBtn, runX - S(10) - cw, btnY, cw, bh, TRUE);
    InvalidateRect(g.hwnd, nullptr, FALSE);
}

static void copyLogToClipboard() {
    int len = GetWindowTextLengthW(g.log);
    if (len <= 0) return;
    std::wstring text((size_t)len + 1, L'\0');
    GetWindowTextW(g.log, &text[0], len + 1);
    text.resize((size_t)len);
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

// Checks that this user can read state.json and write in the data folder.
// Returns false with a short message when access is missing.
static bool checkDataAccess(const std::wstring& dataDir, std::wstring& why) {
    std::wstring statePath = dataDir + L"\\state.json";
    HANDLE rh = CreateFileW(statePath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (rh == INVALID_HANDLE_VALUE) {
        why = L"This app needs access to the FileAccessMonitor folder to run.";
        return false;
    }
    CloseHandle(rh);
    std::wstring probe = dataDir + L"\\aba-any-test-probe.tmp";
    HANDLE ph = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (ph == INVALID_HANDLE_VALUE) {
        why = L"This app needs access to the FileAccessMonitor folder to run.";
        return false;
    }
    CloseHandle(ph);
    return true;
}

// Fills the bait list from state.json when the app can read the data folder.
// Without that access (no administrator), the bait is chosen by hand with
// the Select bait button.
static void refreshBaits() {
    if (!g.combo) return;
    std::string keepPath;
    int cur = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
    if (cur >= 0 && cur < (int)g.choices.size()) keepPath = g.choices[cur].path;

    g.choices.clear();
    SendMessageW(g.combo, CB_RESETCONTENT, 0, 0);

    std::wstring dataDir = programDataDir();
    std::wstring accessWhy;
    g.dataAccess = checkDataAccess(dataDir, accessWhy);

    if (g.dataAccess) {
        std::string stateText;
        bool stateOk = readFileBytes(dataDir + L"\\state.json", stateText);
        if (stateOk) {
            mini_json::Value state;
            if (mini_json::parse(stateText, state, nullptr)) {
                std::vector<BaitChoice> list;
                std::string why;
                if (collectBaits(state, list, why)) {
                    for (const BaitChoice& b : list) {
                        BaitItem item;
                        item.path = b.path;
                        item.text = b.id + "  |  " + b.path;
                        g.choices.push_back(item);
                    }
                }
            }
        }

        int select = 0;
        for (size_t i = 0; i < g.choices.size(); ++i) {
            std::wstring item = u8to16(g.choices[i].text);
            SendMessageW(g.combo, CB_ADDSTRING, 0, (LPARAM)item.c_str());
            if (!keepPath.empty() && samePath(g.choices[i].path, keepPath)) select = (int)i;
        }
        if (!g.choices.empty()) {
            SendMessageW(g.combo, CB_SETCURSEL, (WPARAM)select, 0);
            EnableWindow(g.combo, TRUE);
            if (g.runBtn) EnableWindow(g.runBtn, TRUE);
            if (g.browseBtn) EnableWindow(g.browseBtn, TRUE);
            if (g.statusKind == STATUS_FAIL) {
                setStatus(L"Ready. Pick a bait, then click Run test.", STATUS_IDLE);
            }
        } else {
            EnableWindow(g.combo, FALSE);
            if (g.runBtn) EnableWindow(g.runBtn, FALSE);
            if (g.browseBtn) EnableWindow(g.browseBtn, TRUE);
            if (!stateOk) {
                setStatus(L"Cannot read state.json. Use Select bait to pick a bait by hand.", STATUS_FAIL);
            } else {
                setStatus(L"No active bait found. Use Select bait to pick a bait by hand.", STATUS_FAIL);
            }
        }
    } else {
        // No administrator: the data folder is not readable, so the bait must
        // be picked by hand.
        BaitItem item;
        item.path = u16to8(g.manualBait);
        item.text = g.manualBait.empty() ? std::string("(no bait selected - click Select bait)")
                                         : "manual  |  " + item.path;
        g.choices.push_back(item);
        std::wstring w = u8to16(item.text);
        SendMessageW(g.combo, CB_ADDSTRING, 0, (LPARAM)w.c_str());
        SendMessageW(g.combo, CB_SETCURSEL, 0, 0);
        EnableWindow(g.combo, FALSE);
        if (g.browseBtn) EnableWindow(g.browseBtn, TRUE);
        if (g.runBtn) EnableWindow(g.runBtn, g.manualBait.empty() ? FALSE : TRUE);
        if (g.manualBait.empty()) {
            setStatus(L"Not running as administrator. Click Select bait to pick a bait file.", STATUS_IDLE);
        } else {
            setStatus(L"Not running as administrator. Click Run test to start.", STATUS_IDLE);
        }
    }
    InvalidateRect(g.combo, nullptr, TRUE);
}

// Lets the user pick any bait file by hand (also works without administrator).
static void browseBait() {
    if (g.running || !g.hwnd) return;
    wchar_t file[MAX_PATH * 4] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g.hwnd;
    ofn.lpstrFilter = L"All files\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = (DWORD)(sizeof file / sizeof file[0]);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Select a bait file to test";
    if (!GetOpenFileNameW(&ofn)) return;
    g.manualBait = file;
    if (g.dataAccess) {
        // Administrator: show the picked file instead of the state.json list.
        BaitItem item;
        item.path = u16to8(g.manualBait);
        item.text = "manual  |  " + item.path;
        g.choices.clear();
        SendMessageW(g.combo, CB_RESETCONTENT, 0, 0);
        g.choices.push_back(item);
        std::wstring w = u8to16(item.text);
        SendMessageW(g.combo, CB_ADDSTRING, 0, (LPARAM)w.c_str());
        SendMessageW(g.combo, CB_SETCURSEL, 0, 0);
        EnableWindow(g.combo, TRUE);
        if (g.runBtn) EnableWindow(g.runBtn, TRUE);
        setStatus(L"Bait selected by hand. Click Run test to start.", STATUS_IDLE);
    } else {
        refreshBaits();
    }
    InvalidateRect(g.combo, nullptr, TRUE);
}

static void startTest() {
    if (g.running) return;
    std::string target;
    int sel = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
    if (sel >= 0 && sel < (int)g.choices.size()) target = g.choices[sel].path;
    if (target.empty()) target = u16to8(g.manualBait);
    if (target.empty()) return;

    g.running = true;
    EnableWindow(g.runBtn, FALSE);
    EnableWindow(g.copyBtn, FALSE);
    EnableWindow(g.browseBtn, FALSE);
    EnableWindow(g.combo, FALSE);
    setStatus(L"Running the test. This takes about 15 seconds...", STATUS_RUN);
    SetWindowTextW(g.log, L"Preparing the test...\r\n");
    InvalidateRect(g.runBtn, nullptr, TRUE);
    InvalidateRect(g.copyBtn, nullptr, TRUE);
    InvalidateRect(g.browseBtn, nullptr, TRUE);
    if (g.worker.joinable()) g.worker.join();
    HWND hwnd = g.hwnd;
    bool access = g.dataAccess;
    g.worker = std::thread([hwnd, target, access]() {
        TestResult* r = new TestResult(runTest(target, access));
        PostMessageW(hwnd, WM_APP_DONE, r->passed ? 1 : 0, (LPARAM)r);
    });
}

// Draws the pressed/hover state of the owner-drawn buttons.
static LRESULT CALLBACK hoverProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam) {
    WNDPROC old = (h == g.runBtn) ? g.runProc : (h == g.browseBtn) ? g.browseProc : g.copyProc;
    bool& hv = (h == g.runBtn) ? g.hoverRun : (h == g.browseBtn) ? g.hoverBrowse : g.hoverCopy;
    if (msg == WM_MOUSEMOVE) {
        if (!hv) {
            hv = true;
            TRACKMOUSEEVENT tme{sizeof tme, TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            InvalidateRect(h, nullptr, TRUE);
        }
    } else if (msg == WM_MOUSELEAVE) {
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
    HGDIOBJ trash[16];
    int ntrash = 0;

    HBRUSH bg = CreateSolidBrush(C_BG);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);

    int m = S(24);

    // App icon: rounded blue tile with a white check mark.
    RECT ico{m, S(22), m + S(44), S(66)};
    HBRUSH ab = CreateSolidBrush(C_ACCENT);
    HPEN ap = CreatePen(PS_SOLID, 1, C_ACCENT);
    SelectObject(mem, ab);
    SelectObject(mem, ap);
    RoundRect(mem, ico.left, ico.top, ico.right, ico.bottom, S(12), S(12));
    SelectObject(mem, GetStockObject(NULL_PEN));
    HPEN cpen = CreatePen(PS_SOLID, S(3), RGB(255, 255, 255));
    SelectObject(mem, cpen);
    POINT chk[3] = {{m + S(11), S(44)}, {m + S(19), S(52)}, {m + S(33), S(36)}};
    Polyline(mem, chk, 3);
    trash[ntrash++] = cpen;
    trash[ntrash++] = ap;
    trash[ntrash++] = ab;

    SetBkMode(mem, TRANSPARENT);

    // Title and subtitle.
    SelectObject(mem, g.fTitle);
    SetTextColor(mem, C_TEXT);
    RECT tr{m + S(58), S(14), rc.right - m, S(48)};
    DrawTextW(mem, L"ABA Any Test", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(mem, g.fSub);
    SetTextColor(mem, C_MUTED);
    RECT sr{m + S(58), S(48), rc.right - m, S(72)};
    DrawTextW(mem, L"Runs one harmless bait test and shows the ABA alert details and findings.",
              -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Divider.
    HPEN dp = CreatePen(PS_SOLID, 1, C_LINE);
    SelectObject(mem, dp);
    MoveToEx(mem, m, S(92), nullptr);
    LineTo(mem, rc.right - m, S(92));
    trash[ntrash++] = dp;

    // Label over the drop-down.
    SelectObject(mem, g.fLabel);
    SetTextColor(mem, C_MUTED);
    RECT lr{m, S(104), rc.right - m, S(124)};
    DrawTextW(mem, L"TEST TO RUN", -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Status pill.
    RECT pill{m, S(180), rc.right - m, S(218)};
    COLORREF pbg, pfg, pdot;
    switch (g.statusKind) {
        case STATUS_RUN:
            pbg = RGB(42, 35, 21); pfg = RGB(245, 185, 66); pdot = RGB(245, 185, 66);
            break;
        case STATUS_PASS:
            pbg = RGB(18, 42, 29); pfg = RGB(74, 222, 128); pdot = RGB(34, 197, 94);
            break;
        case STATUS_FAIL:
            pbg = RGB(45, 22, 22); pfg = RGB(248, 113, 113); pdot = RGB(239, 68, 68);
            break;
        default:
            pbg = RGB(24, 32, 44); pfg = RGB(160, 176, 198); pdot = RGB(100, 116, 139);
            break;
    }
    HBRUSH pb = CreateSolidBrush(pbg);
    HPEN pp = CreatePen(PS_SOLID, 1, pbg);
    SelectObject(mem, pb);
    SelectObject(mem, pp);
    RoundRect(mem, pill.left, pill.top, pill.right, pill.bottom, S(10), S(10));
    HBRUSH db = CreateSolidBrush(pdot);
    SelectObject(mem, db);
    SelectObject(mem, GetStockObject(NULL_PEN));
    Ellipse(mem, pill.left + S(14), pill.top + S(14), pill.left + S(24), pill.top + S(24));
    trash[ntrash++] = db;
    trash[ntrash++] = pp;
    trash[ntrash++] = pb;
    SelectObject(mem, g.fStatus);
    SetTextColor(mem, pfg);
    RECT str{pill.left + S(34), pill.top, pill.right - S(12), pill.bottom};
    DrawTextW(mem, g.statusText.c_str(), -1, &str,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Frame around the log box.
    int bh = S(38);
    int btnY = rc.bottom - m - bh;
    int logTop = S(236);
    int logBottom = btnY - S(16);
    HBRUSH lb = CreateSolidBrush(C_LINE);
    RECT lf{m - 1, logTop - 1, rc.right - m + 1, logBottom + 1};
    FillRect(mem, &lf, lb);
    DeleteObject(lb);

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
    bool hover = (dis->CtlID == IDC_RUN) ? g.hoverRun : (dis->CtlID == IDC_BROWSE) ? g.hoverBrowse : g.hoverCopy;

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

static void drawOwnerCombo(const DRAWITEMSTRUCT* dis) {
    auto S = [](int v) -> int { return (int)(v * g.scale + 0.5); };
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
        text = L"(no active bait found)";
    }

    RECT tr = dis->rcItem;
    tr.left += S(10);
    tr.right -= S(6);
    SetBkMode(dis->hDC, TRANSPARENT);
    COLORREF fg = C_TEXT;
    if (empty) fg = RGB(100, 116, 139);
    else if (inList && selected) fg = RGB(255, 255, 255);
    if (dis->itemState & ODS_DISABLED) fg = RGB(100, 116, 139);
    SetTextColor(dis->hDC, fg);
    HGDIOBJ of = SelectObject(dis->hDC, g.fCombo);
    DrawTextW(dis->hDC, text.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(dis->hDC, of);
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
            g.fLabel = makeFont(8, 700, L"Segoe UI", dpi);
            g.fStatus = makeFont(11, 600, L"Segoe UI", dpi);
            g.fLog = makeFont(10, FW_NORMAL, L"Consolas", dpi);
            g.fBtn = makeFont(10, 600, L"Segoe UI", dpi);
            g.fCombo = makeFont(10, FW_NORMAL, L"Segoe UI", dpi);
            g.logBrush = CreateSolidBrush(C_LOG_BG);

            HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
            g.combo = CreateWindowExW(0, L"COMBOBOX", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL |
                                          CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                                      0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_COMBO, inst, nullptr);
            g.log = CreateWindowExW(0, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE |
                                        ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL,
                                    0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_LOG, inst, nullptr);
            g.runBtn = CreateWindowExW(0, L"BUTTON", L"Run test",
                                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                       0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_RUN, inst, nullptr);
            g.copyBtn = CreateWindowExW(0, L"BUTTON", L"Copy log",
                                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                        0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_COPY, inst, nullptr);
            g.browseBtn = CreateWindowExW(0, L"BUTTON", L"Select bait",
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                          0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_BROWSE, inst, nullptr);

            SendMessageW(g.combo, WM_SETFONT, (WPARAM)g.fCombo, TRUE);
            SendMessageW(g.combo, CB_SETDROPPEDWIDTH, (WPARAM)(int)(700 * g.scale + 0.5), 0);
            SendMessageW(g.log, WM_SETFONT, (WPARAM)g.fLog, TRUE);

            // Dark title bar, dark drop-down and dark scrollbar where Windows allows it.
            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, 20, &dark, sizeof dark);
            SetWindowTheme(g.combo, L"DarkMode_Explorer", nullptr);
            SetWindowTheme(g.log, L"DarkMode_Explorer", nullptr);

            g.runProc = (WNDPROC)SetWindowLongPtrW(g.runBtn, GWLP_WNDPROC, (LONG_PTR)hoverProc);
            g.copyProc = (WNDPROC)SetWindowLongPtrW(g.copyBtn, GWLP_WNDPROC, (LONG_PTR)hoverProc);
            g.browseProc = (WNDPROC)SetWindowLongPtrW(g.browseBtn, GWLP_WNDPROC, (LONG_PTR)hoverProc);

            layoutControls();
            refreshBaits();
            return 0;
        }
        case WM_MEASUREITEM: {
            MEASUREITEMSTRUCT* mis = (MEASUREITEMSTRUCT*)lParam;
            if (mis && mis->CtlID == IDC_COMBO) {
                mis->itemHeight = (UINT)(int)(30 * g.scale + 0.5);
                return TRUE;
            }
            break;
        }
        case WM_DRAWITEM: {
            const DRAWITEMSTRUCT* dis = (const DRAWITEMSTRUCT*)lParam;
            if (dis && (dis->CtlID == IDC_RUN || dis->CtlID == IDC_COPY || dis->CtlID == IDC_BROWSE)) {
                drawOwnerButton(dis);
                return TRUE;
            }
            if (dis && dis->CtlID == IDC_COMBO) {
                drawOwnerCombo(dis);
                return TRUE;
            }
            break;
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
        case WM_CTLCOLORSTATIC: {
            HWND c = (HWND)lParam;
            if (c == g.log) {
                HDC dc = (HDC)wParam;
                SetTextColor(dc, C_LOG_TEXT);
                SetBkColor(dc, C_LOG_BG);
                return (LRESULT)(INT_PTR)g.logBrush;
            }
            break;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_RUN && HIWORD(wParam) == BN_CLICKED) {
                startTest();
            } else if (id == IDC_COPY && HIWORD(wParam) == BN_CLICKED) {
                copyLogToClipboard();
            } else if (id == IDC_BROWSE && HIWORD(wParam) == BN_CLICKED) {
                browseBait();
            } else if (id == IDC_COMBO && HIWORD(wParam) == CBN_SELCHANGE) {
                InvalidateRect(g.combo, nullptr, TRUE);
            }
            return 0;
        }
        case WM_APP_DONE: {
            std::unique_ptr<TestResult> r((TestResult*)lParam);
            g.running = false;
            g.hoverRun = false;
            g.hoverCopy = false;
            g.hoverBrowse = false;
            EnableWindow(g.runBtn, TRUE);
            EnableWindow(g.copyBtn, TRUE);
            EnableWindow(g.browseBtn, TRUE);
            InvalidateRect(g.runBtn, nullptr, TRUE);
            InvalidateRect(g.copyBtn, nullptr, TRUE);
            InvalidateRect(g.browseBtn, nullptr, TRUE);
            refreshBaits();
            if (r) {
                SetWindowTextW(g.log, u8to16(r->log).c_str());
                if (!r->statusText.empty()) {
                    setStatus(r->statusText.c_str(), r->statusKind);
                } else if (r->passed) {
                    setStatus(L"PASS - ABA marked the alert as a test.", STATUS_PASS);
                } else {
                    setStatus(L"FAIL - ABA did not mark the alert as a test.", STATUS_FAIL);
                }
            }
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (g.worker.joinable()) g.worker.detach();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int showCmd) {
    // Reader mode: a temp copy of this program started by the GUI.
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        bool reader = argc >= 3 && wcscmp(argv[1], L"--aba-external-reader") == 0;
        std::wstring target = reader ? std::wstring(argv[2]) : std::wstring();
        LocalFree(argv);
        if (reader) return runReader(target);
    }

    SetProcessDPIAware();

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.lpszClassName = L"AbaAnyTestWindow";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<ULONG_PTR>(COLOR_WINDOW + 1));
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    if (!RegisterClassW(&wc)) return 1;

    HDC screen = GetDC(nullptr);
    int dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen) ReleaseDC(nullptr, screen);
    if (dpi <= 0) dpi = 96;
    double s = dpi / 96.0;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT rc{0, 0, (LONG)(780 * s + 0.5), (LONG)(640 * s + 0.5)};
    AdjustWindowRectEx(&rc, style, FALSE, 0);

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - w) / 2;
    int y = work.top + ((work.bottom - work.top) - h) / 2;
    if (x < work.left) x = work.left;
    if (y < work.top) y = work.top;

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"ABA Any Test", style,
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
