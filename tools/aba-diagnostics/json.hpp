// Small, dependency-free JSON reader for the ABA Any Test tool.
// It only has to read ABA's state.json and alert files, but handles all of
// JSON: objects, arrays, strings with escapes, numbers, true/false/null.
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace mini_json {

struct Value {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    bool isInt = false;
    long long integer = 0;
    double number = 0.0;
    std::string string;
    std::vector<Value> array;
    std::vector<std::pair<std::string, Value>> object;

    const Value* find(const char* key) const {
        if (type != Type::Object) return nullptr;
        for (auto it = object.rbegin(); it != object.rend(); ++it) {
            if (it->first == key) return &it->second;
        }
        return nullptr;
    }

    const Value* at(size_t i) const {
        if (type != Type::Array || i >= array.size()) return nullptr;
        return &array[i];
    }

    size_t size() const {
        if (type == Type::Array) return array.size();
        if (type == Type::Object) return object.size();
        return 0;
    }

    std::string asString(const std::string& def = std::string()) const {
        return type == Type::String ? string : def;
    }

    bool asBool(bool def = false) const {
        if (type == Type::Bool) return boolean;
        return def;
    }

    long long asInt(long long def = 0) const {
        if (type == Type::Number) return isInt ? integer : (long long)number;
        return def;
    }
};

class Parser {
public:
    explicit Parser(const std::string& text) : s_(text) {}

    bool parseDocument(Value& out, std::string* error) {
        skipSpace();
        if (!parseValue(out, 0)) {
            if (error) *error = error_;
            return false;
        }
        skipSpace();
        if (pos_ != s_.size()) {
            if (error) *error = "trailing characters after JSON value";
            return false;
        }
        return true;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;
    std::string error_;

    bool fail(const char* msg) {
        if (error_.empty()) {
            error_ = msg;
            error_ += " at byte ";
            error_ += std::to_string(pos_);
        }
        return false;
    }

    void skipSpace() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool parseValue(Value& out, int depth) {
        if (depth > 64) return fail("JSON nested too deeply");
        skipSpace();
        if (pos_ >= s_.size()) return fail("unexpected end of JSON");
        char c = s_[pos_];
        switch (c) {
            case '{': return parseObject(out, depth);
            case '[': return parseArray(out, depth);
            case '"': {
                out = Value();
                out.type = Value::Type::String;
                return parseString(out.string);
            }
            case 't':
                if (s_.compare(pos_, 4, "true") == 0) {
                    pos_ += 4;
                    out = Value();
                    out.type = Value::Type::Bool;
                    out.boolean = true;
                    return true;
                }
                return fail("invalid literal");
            case 'f':
                if (s_.compare(pos_, 5, "false") == 0) {
                    pos_ += 5;
                    out = Value();
                    out.type = Value::Type::Bool;
                    out.boolean = false;
                    return true;
                }
                return fail("invalid literal");
            case 'n':
                if (s_.compare(pos_, 4, "null") == 0) {
                    pos_ += 4;
                    out = Value();
                    return true;
                }
                return fail("invalid literal");
            default:
                if (c == '-' || (c >= '0' && c <= '9')) return parseNumber(out);
                return fail("unexpected character");
        }
    }

    bool parseObject(Value& out, int depth) {
        out = Value();
        out.type = Value::Type::Object;
        ++pos_;  // {
        skipSpace();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skipSpace();
            if (pos_ >= s_.size() || s_[pos_] != '"') return fail("object key must be a string");
            std::string key;
            if (!parseString(key)) return false;
            skipSpace();
            if (pos_ >= s_.size() || s_[pos_] != ':') return fail("expected ':'");
            ++pos_;
            Value val;
            if (!parseValue(val, depth + 1)) return false;
            out.object.emplace_back(std::move(key), std::move(val));
            skipSpace();
            if (pos_ >= s_.size()) return fail("unterminated object");
            if (s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or '}'");
        }
    }

    bool parseArray(Value& out, int depth) {
        out = Value();
        out.type = Value::Type::Array;
        ++pos_;  // [
        skipSpace();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            Value val;
            if (!parseValue(val, depth + 1)) return false;
            out.array.push_back(std::move(val));
            skipSpace();
            if (pos_ >= s_.size()) return fail("unterminated array");
            if (s_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or ']'");
        }
    }

    static void appendUtf8(std::string& out, unsigned int cp) {
        if (cp < 0x80) {
            out += (char)cp;
        } else if (cp < 0x800) {
            out += (char)(0xC0 | (cp >> 6));
            out += (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += (char)(0xE0 | (cp >> 12));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        } else {
            out += (char)(0xF0 | (cp >> 18));
            out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
    }

    bool parseHex4(unsigned int& cp) {
        if (pos_ + 4 > s_.size()) return fail("short \\u escape");
        cp = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') cp |= (unsigned int)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') cp |= (unsigned int)(c - 'A' + 10);
            else return fail("bad \\u escape");
        }
        return true;
    }

    bool parseString(std::string& out) {
        out.clear();
        ++pos_;  // opening quote
        while (pos_ < s_.size()) {
            unsigned char c = (unsigned char)s_[pos_++];
            if (c == '"') return true;
            if (c < 0x20) return fail("control character in string");
            if (c != '\\') {
                out += (char)c;
                continue;
            }
            if (pos_ >= s_.size()) return fail("short escape");
            char e = s_[pos_++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    unsigned int cp = 0;
                    if (!parseHex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() &&
                        s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        size_t save = pos_;
                        pos_ += 2;
                        unsigned int lo = 0;
                        if (!parseHex4(lo)) return false;
                        if (lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        } else {
                            pos_ = save;
                        }
                    }
                    appendUtf8(out, cp);
                    break;
                }
                default:
                    return fail("unknown escape");
            }
        }
        return fail("unterminated string");
    }

    bool parseNumber(Value& out) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size()) return fail("bad number");
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            return fail("bad number");
        }
        bool isInt = true;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            isInt = false;
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return fail("bad number");
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            isInt = false;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return fail("bad number");
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        std::string tok = s_.substr(start, pos_ - start);
        out = Value();
        out.type = Value::Type::Number;
        if (isInt) {
            errno = 0;
            char* end = nullptr;
            long long v = std::strtoll(tok.c_str(), &end, 10);
            if (errno == ERANGE || end == tok.c_str() || *end != '\0') {
                out.isInt = false;
                out.number = std::strtod(tok.c_str(), nullptr);
            } else {
                out.isInt = true;
                out.integer = v;
                out.number = (double)v;
            }
        } else {
            out.isInt = false;
            out.number = std::strtod(tok.c_str(), nullptr);
        }
        return true;
    }
};

inline bool parse(const std::string& text, Value& out, std::string* error = nullptr) {
    Parser p(text);
    return p.parseDocument(out, error);
}

}  // namespace mini_json
