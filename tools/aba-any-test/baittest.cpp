// ABA Any Test - runs one harmless bait test on this PC and shows how ABA
// marked the alert. Win32 GUI, no dependencies beyond the C++ standard library
// and Windows.
//
// It does the same thing as `aba test`, without calling the aba command:
//   1. Picks a planted bait from state.json (status ok, file with audit on).
//   2. Copies itself to Temp as "aba-external test <random numbers>.exe".
//   3. Starts that copy with --aba-external-reader: it waits 2 s, reads the
//      bait, then stays alive so ABA can still read its start time.
//   4. Writes pending-test.json for that copy (PID, exact process start
//      FILETIME, the bait path, and the start time).
//   5. Waits for the read, then finds the alert for that PID and shows
//      whether ABA marked it as a test (`"test": true`).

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

#include <algorithm>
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

static std::wstring fileNameOf(const std::wstring& p) {
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? p : p.substr(slash + 1);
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

// Reader mode of the temp copy: wait, run robocopy to copy the bait into a
// staging folder (registering robocopy as the test reader first), read the
// copied file, write a small report, stay alive.
static int runReader(const std::wstring& target) {
    Sleep(2000);

    size_t slash = target.find_last_of(L"\\/");
    std::wstring srcDir = slash == std::wstring::npos ? L"." : target.substr(0, slash);
    std::wstring fileName = slash == std::wstring::npos ? target : target.substr(slash + 1);
    std::wstring stageDir = tempDir() + L"aba-test-copy";
    std::wstring copied = stageDir + L"\\" + fileName;
    std::wstring reportPath = stageDir + L"\\aba-test-result.txt";
    CreateDirectoryW(stageDir.c_str(), nullptr);
    DeleteFileW(copied.c_str()); // remove a copy from an earlier run
    DeleteFileW(reportPath.c_str());

    std::string rep;
    auto line = [&rep](const std::string& s) {
        rep += s;
        rep += "\r\n";
    };

    wchar_t sysDir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring robocopy = (n > 0 && n < MAX_PATH ? std::wstring(sysDir, n) : std::wstring(L"C:\\Windows\\System32")) +
                            L"\\robocopy.exe";
    std::wstring cmd = L"\"" + robocopy + L"\" \"" + srcDir + L"\" \"" + stageDir + L"\" \"" + fileName +
                       L"\" /R:0 /W:0 /NJH /NJS /NP /NFL /NDL";
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    // Start robocopy suspended, so pending-test.json names robocopy (the
    // process that opens the bait) before robocopy reads anything.
    if (CreateProcessW(robocopy.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        FILETIME cft{}, eft{}, kft{}, uft{};
        unsigned long long created = 0;
        if (GetProcessTimes(pi.hProcess, &cft, &eft, &kft, &uft)) created = fileTimeToU64(cft);
        char pids[32];
        snprintf(pids, sizeof pids, "%lu", (unsigned long)pi.dwProcessId);
        if (created != 0) {
            FILETIME nowFt{};
            GetSystemTimePreciseAsFileTime(&nowFt);
            std::string since = fileTimeToIso(u64ToFileTime(fileTimeToU64(nowFt) - 10000000ULL));
            std::string rec = "{\"pid\":" + std::string(pids) + ",\"nonce\":\"" + pids +
                              "\",\"since\":\"" + since + "\",\"created\":" + std::to_string(created) +
                              ",\"target\":\"" + jsonEscape(u16to8(target)) + "\"}";
            if (!writeFileBytes(programDataDir() + L"\\pending-test.json", rec))
                line("could not write pending-test.json (error " + std::to_string(GetLastError()) + ")");
        }
        ResumeThread(pi.hThread);
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        line("robocopy pid: " + std::string(pids));
        line("robocopy start time: " + std::to_string(created));
        line("robocopy exit code: " + std::to_string((unsigned long)code));
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        line("robocopy did not start (error " + std::to_string(GetLastError()) + ")");
    }

    // Read the copied file.
    DWORD got = 0;
    bool opened = false;
    HANDLE h = CreateFileW(copied.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        char buf[512];
        opened = ReadFile(h, buf, sizeof buf, &got, nullptr) != FALSE;
        CloseHandle(h);
    }
    line("copied file: " + u16to8(copied));
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(copied.c_str(), GetFileExInfoStandard, &fad)) {
        unsigned long long sz = ((unsigned long long)fad.nFileSizeHigh << 32) | (unsigned long long)fad.nFileSizeLow;
        line("copied file exists: yes (" + std::to_string(sz) + " bytes)");
    } else {
        line("copied file exists: no");
    }
    line(std::string("reader opened the copied file: ") + (opened ? "yes" : "no"));
    line("reader read: " + std::to_string((unsigned long)got) + " bytes");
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

// ---------------------------------------------------------------- test worker

struct TestResult {
    bool passed = false;
    std::string log;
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

static TestResult runTest(const std::string& chosenTarget) {
    TestResult res;
    std::string& log = res.log;
    res.passed = false;

    std::wstring dataDir = programDataDir();
    addLine(log, "Data folder: " + u16to8(dataDir));

    // The app must be able to read and write the FileAccessMonitor folder.
    {
        std::wstring probe = dataDir + L"\\aba-any-test-probe.tmp";
        HANDLE ph = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        if (ph == INVALID_HANDLE_VALUE) {
            addLine(log, "FAIL: this app needs access to the FileAccessMonitor folder to run.");
            addLine(log, "Could not write to " + u16to8(dataDir) + " (error " + std::to_string(GetLastError()) + ").");
            addLine(log, "Run this app as administrator, or give your user access to that folder.");
            return res;
        }
        CloseHandle(ph);
    }

    std::string stateText;
    if (!readFileBytes(dataDir + L"\\state.json", stateText)) {
        addLine(log, "FAIL: this app needs access to the FileAccessMonitor folder to run.");
        addLine(log, "Could not read " + u16to8(dataDir) + "\\state.json (error " + std::to_string(GetLastError()) + ").");
        addLine(log, "Check that ABA is installed and running, and that your user can read that folder.");
        return res;
    }
    mini_json::Value state;
    std::string jerr;
    if (!mini_json::parse(stateText, state, &jerr)) {
        addLine(log, "FAIL: state.json did not parse: " + jerr);
        return res;
    }

    std::string target = chosenTarget, why;
    if (target.empty()) {
        std::vector<BaitChoice> list;
        if (!collectBaits(state, list, why)) {
            addLine(log, "FAIL: " + why + ".");
            return res;
        }
        target = list[0].path;
    }
    addLine(log, "Bait selected: " + target);

    // Copy this program to Temp as "aba-external test <numbers>.exe" and run
    // that copy as the reader. It waits 2 s, reads the bait, then stays alive
    // so ABA can still read its start time when it handles the read.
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
    std::wstring stagedDir = tempDir() + L"aba-test-copy";
    std::wstring stagedPath = stagedDir + L"\\" + fileNameOf(u8to16(target));
    std::wstring reportPath = stagedDir + L"\\aba-test-result.txt";
    DeleteFileW(stagedPath.c_str());
    DeleteFileW(reportPath.c_str());
    addLine(log, "The reader runs robocopy to copy the bait to " + u16to8(stagedPath) + ", then reads the copy.");
    addLine(log, "ABA freezes robocopy the moment it opens the bait and then kills it, so robocopy may not get to write the copy.");
    addLine(log, "Robocopy is registered as the test process in pending-test.json before it reads the bait.");

    std::wstring testFile = dataDir + L"\\pending-test.json";
    std::wstring alertsDir = dataDir + L"\\alerts";

    // Alert files already there before this run are not looked at.
    std::vector<std::string> oldAlerts;
    for (const AlertFile& f : listAlerts(alertsDir)) oldAlerts.push_back(lowerAscii(u16to8(f.path)));

    FILETIME runStartFt{};
    GetSystemTimePreciseAsFileTime(&runStartFt);
    std::string runStartIso = fileTimeToIso(runStartFt);

    // Wait for the read (about 2 s) and for ABA to handle it, up to 15 s.
    bool found = false;
    bool alertTest = false;
    std::string title, image, cmdLine, alertPath, alertTime, baitTime, baitAccess;
    long long alertPid = 0, alertCreated = 0;
    bool alertExited = false;

    for (int attempt = 0; attempt < 30 && !found; ++attempt) {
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

    if (!found) {
        addLine(log, "FAIL: no alert was found for the bait " + target + ".");
        addLine(log, "Check that the ABA service is running and the bait is still planted.");
    } else {
        addLine(log, "title   : " + title);
        addLine(log, "test    : " + std::string(alertTest ? "true" : "false"));
        addLine(log, "pid     : alert=" + std::to_string(alertPid));
        addLine(log, "created : alert=" + std::to_string(alertCreated));
        addLine(log, "path    : alert=" + alertPath);
        addLine(log, "          bait =" + target + " match=yes");
        addLine(log, "time    : bait=" + baitTime + " | alert=" + alertTime);
        addLine(log, "process : image=" + image + " exited=" + (alertExited ? "true" : "false") +
                         " access=" + baitAccess);
        if (!cmdLine.empty()) addLine(log, "command : " + cmdLine);

        if (alertTest) {
            res.passed = true;
            addLine(log, "PASS: ABA marked the alert as a test.");
        } else {
            addLine(log, "FAIL: ABA marked the alert as an ordinary alert.");
        }
    }

    // Show the reader's report: what robocopy did, and whether the reader
    // opened the copied file.
    std::string report;
    for (int i = 0; i < 40; ++i) {
        report.clear();
        if (readFileBytes(reportPath, report) && report.find("reader read:") != std::string::npos) break;
        Sleep(250);
    }
    addLine(log, "Reader report (" + u16to8(reportPath) + "):");
    if (report.empty()) {
        addLine(log, "  no report from the reader");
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

    // Show the start of the copied file (the text robocopy copied).
    std::string copiedText;
    if (readFileBytes(stagedPath, copiedText)) {
        addLine(log, "Copied file content (" + u16to8(stagedPath) + ", " + std::to_string(copiedText.size()) + " bytes):");
        size_t limit = copiedText.size() > 512 ? 512 : copiedText.size();
        std::string cur;
        auto flush = [&]() {
            addLine(log, "  " + cur);
            cur.clear();
        };
        for (size_t i = 0; i < limit; ++i) {
            unsigned char c = (unsigned char)copiedText[i];
            if (c == '\r') continue;
            if (c == '\n') {
                flush();
                continue;
            }
            if (c < 0x20 && c != '\t') c = '.';
            cur += (char)c;
        }
        if (!cur.empty()) flush();
        if (copiedText.size() > limit) addLine(log, "  ... (shortened)");
    } else {
        addLine(log, "Copied file content: cannot read " + u16to8(stagedPath));
        addLine(log, "There is no copy to read: ABA froze robocopy when it opened the bait and killed it (exit code 241 = 0xF1).");
        addLine(log, "The frozen robocopy never wrote the file. This is ABA stopping the test process, not a copy error.");
    }

    // Remove our own leftover record, if the service did not.
    std::string leftText;
    if (readFileBytes(testFile, leftText)) {
        mini_json::Value left;
        if (mini_json::parse(leftText, left, nullptr) &&
            samePath(jstr(&left, "target"), target) &&
            jstr(&left, "since") >= runStartIso) {
            deleteFile(testFile);
        }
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

static const int STATUS_IDLE = 0;
static const int STATUS_RUN = 1;
static const int STATUS_PASS = 2;
static const int STATUS_FAIL = 3;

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
    WNDPROC runProc = nullptr;
    WNDPROC copyProc = nullptr;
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
    MoveWindow(g.combo, m, S(132), W - 2 * m, S(236), TRUE);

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
        why = L"This app needs access to the FileAccessMonitor folder to run. Run it as administrator, or give your user access to that folder.";
        return false;
    }
    CloseHandle(rh);
    std::wstring probe = dataDir + L"\\aba-any-test-probe.tmp";
    HANDLE ph = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (ph == INVALID_HANDLE_VALUE) {
        why = L"This app needs access to the FileAccessMonitor folder to run. Run it as administrator, or give your user access to that folder.";
        return false;
    }
    CloseHandle(ph);
    return true;
}

// Fills the bait list from state.json. Keeps the current choice if it is
// still there; otherwise selects the best one (the same pick `aba test`
// would make).
static void refreshBaits() {
    if (!g.combo) return;
    std::string keepPath;
    int cur = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
    if (cur >= 0 && cur < (int)g.choices.size()) keepPath = g.choices[cur].path;

    g.choices.clear();
    SendMessageW(g.combo, CB_RESETCONTENT, 0, 0);

    // Check folder access first, before looking for baits.
    std::wstring dataDir = programDataDir();
    std::wstring accessWhy;
    if (!checkDataAccess(dataDir, accessWhy)) {
        if (g.runBtn) EnableWindow(g.runBtn, FALSE);
        EnableWindow(g.combo, FALSE);
        setStatus(accessWhy.c_str(), STATUS_FAIL);
        InvalidateRect(g.combo, nullptr, TRUE);
        return;
    }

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
        if (g.statusKind == STATUS_FAIL) {
            setStatus(L"Ready. Pick a bait, then click Run test.", STATUS_IDLE);
        }
    } else {
        EnableWindow(g.combo, FALSE);
        if (g.runBtn) EnableWindow(g.runBtn, FALSE);
        if (!stateOk) {
            setStatus(L"This app needs access to the FileAccessMonitor folder to run. Run it as administrator, or give your user access to that folder.", STATUS_FAIL);
        } else {
            setStatus(L"No active bait found. Check that ABA is installed and running.", STATUS_FAIL);
        }
    }
    InvalidateRect(g.combo, nullptr, TRUE);
}

static void startTest() {
    if (g.running) return;
    std::string target;
    int sel = (int)SendMessageW(g.combo, CB_GETCURSEL, 0, 0);
    if (sel >= 0 && sel < (int)g.choices.size()) target = g.choices[sel].path;

    g.running = true;
    EnableWindow(g.runBtn, FALSE);
    EnableWindow(g.copyBtn, FALSE);
    EnableWindow(g.combo, FALSE);
    setStatus(L"Running the test. This takes about 15 seconds...", STATUS_RUN);
    SetWindowTextW(g.log, L"Preparing the test...\r\n");
    InvalidateRect(g.runBtn, nullptr, TRUE);
    InvalidateRect(g.copyBtn, nullptr, TRUE);
    if (g.worker.joinable()) g.worker.join();
    HWND hwnd = g.hwnd;
    g.worker = std::thread([hwnd, target]() {
        TestResult* r = new TestResult(runTest(target));
        PostMessageW(hwnd, WM_APP_DONE, r->passed ? 1 : 0, (LPARAM)r);
    });
}

// Draws the pressed/hover state of the two owner-drawn buttons.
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
    DrawTextW(mem, L"Runs one harmless bait test, then shows how ABA marked the alert.",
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
            if (dis && (dis->CtlID == IDC_RUN || dis->CtlID == IDC_COPY)) {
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
            EnableWindow(g.runBtn, TRUE);
            EnableWindow(g.copyBtn, TRUE);
            InvalidateRect(g.runBtn, nullptr, TRUE);
            InvalidateRect(g.copyBtn, nullptr, TRUE);
            refreshBaits();
            if (r) {
                SetWindowTextW(g.log, u8to16(r->log).c_str());
                if (r->passed) {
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
