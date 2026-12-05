// ============================================================================
// http.cpp - HTTP/1.1 server, client and demo (RFC 9112)
// ============================================================================

#include "netproto/app/http.hpp"

#include "netproto/core/console.hpp"

#include <cctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace netproto::app::http {

namespace fs = std::filesystem;

namespace {
std::string lower_s(std::string s) {
    for (char& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
std::string http_date() {
    char buf[64];
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
    gmtime_r(&t, &tmv);
    std::strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tmv);
    return buf;
}
bool parse_headers(std::istringstream& is, Headers& h) {
    std::string line;
    while (std::getline(is, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) return true;
        size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) return false;
        h.emplace_back(line.substr(0, colon), trim(line.substr(colon + 1)));
    }
    return true;
}
} // namespace

std::string header_value(const Headers& h, const std::string& name) {
    std::string n = lower_s(name);
    for (const auto& kv : h)
        if (lower_s(kv.first) == n) return kv.second;
    return "";
}

std::string status_reason(int c) {
    switch (c) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 505: return "HTTP Version Not Supported";
    default: return "Unknown";
    }
}

std::string mime_for(const std::string& path) {
    static const std::map<std::string, std::string> m = {
        {".html", "text/html; charset=utf-8"}, {".htm", "text/html; charset=utf-8"}, {".txt", "text/plain; charset=utf-8"},
        {".md", "text/markdown; charset=utf-8"}, {".css", "text/css"}, {".json", "application/json"},
        {".png", "image/png"}, {".jpg", "image/jpeg"}, {".svg", "image/svg+xml"}};
    std::string ext = lower_s(fs::path(path).extension().string());
    auto it = m.find(ext);
    return it == m.end() ? "application/octet-stream" : it->second;
}

std::string serialize(const Request& r) {
    std::string s = r.method + " " + r.target + " " + r.version + "\r\n";
    for (const auto& h : r.headers) s += h.first + ": " + h.second + "\r\n";
    return s + "\r\n" + r.body;
}

std::string serialize_head(const Response& r) {
    std::string s = r.version + " " + std::to_string(r.status) + " " + r.reason + "\r\n";
    for (const auto& h : r.headers) s += h.first + ": " + h.second + "\r\n";
    return s + "\r\n";
}

bool parse_request_head(const std::string& head, Request& r) {
    std::istringstream is(head);
    std::string line;
    if (!std::getline(is, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::istringstream rl(line);
    std::string extra;
    if (!(rl >> r.method >> r.target >> r.version) || (rl >> extra)) return false;
    if (r.version.rfind("HTTP/", 0) != 0) return false;
    r.headers.clear();
    return parse_headers(is, r.headers);
}

bool parse_response_head(const std::string& head, Response& r) {
    std::istringstream is(head);
    std::string line;
    if (!std::getline(is, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    size_t a = line.find(' ');
    if (a == std::string::npos) return false;
    size_t b = line.find(' ', a + 1);
    r.version = line.substr(0, a);
    r.status = std::atoi(line.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1).c_str());
    r.reason = b == std::string::npos ? "" : line.substr(b + 1);
    if (r.status < 100 || r.version.rfind("HTTP/", 0) != 0) return false;
    r.headers.clear();
    return parse_headers(is, r.headers);
}

Site default_site() {
    Site s;
    s.pages["/index.html"] =
        "<!doctype html>\n<html><head><title>netproto</title></head>\n<body><h1>Hello from netproto</h1>\n"
        "<p>Served by a 200-line HTTP/1.1 server.</p></body></html>\n";
    s.pages["/hello.txt"] = "Hello, HTTP!\n";
    return s;
}

Response handle(const Site& site, const Request& req) {
    Response r;
    r.version = "HTTP/1.1";
    auto finish = [&](int code, const std::string& type, const std::string& body) {
        r.status = code;
        r.reason = status_reason(code);
        r.body = body;
        r.headers = {{"Date", http_date()}, {"Server", "netproto/1.0"}, {"Content-Type", type},
                     {"Content-Length", std::to_string(body.size())}};
        return r;
    };
    auto error = [&](int code) {
        Response e = finish(code, "text/plain; charset=utf-8", std::to_string(code) + " " + status_reason(code) + "\n");
        return e;
    };
    if (req.version != "HTTP/1.1" && req.version != "HTTP/1.0") return error(505);
    if (req.method != "GET" && req.method != "HEAD") {
        Response e = error(405);
        e.headers.emplace_back("Allow", "GET, HEAD");
        return e;
    }
    std::string path = req.target.substr(0, req.target.find('?'));
    if (path.empty() || path[0] != '/' || path.find("..") != std::string::npos) return error(400);
    if (path.back() == '/') path += "index.html";

    std::string body;
    bool found = false;
    auto it = site.pages.find(path);
    if (it != site.pages.end()) { body = it->second; found = true; }
    else if (!site.root.empty()) {
        fs::path p = fs::path(site.root) / path.substr(1);
        std::error_code ec;
        if (fs::is_regular_file(p, ec)) {
            std::ifstream f(p, std::ios::binary);
            std::stringstream ss;
            ss << f.rdbuf();
            body = ss.str();
            found = true;
        }
    }
    if (!found) return error(404);
    Response ok = finish(200, mime_for(path), body);
    return ok;
}

bool HttpServer::start(uint16_t port) {
    port_ = port;
    listener_ = tcp_listen(port_);
    if (!listener_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        serve_tcp(listener_, stop, [&](Socket& c) { connection(c, stop); });
    });
    return true;
}

void HttpServer::connection(Socket& c, const std::atomic<bool>& stop) {
    LineReader rd(c, idle_ms_, &stop);
    for (;;) {
        std::string head;
        if (!rd.read_until("\r\n\r\n", head)) return;         // idle timeout or peer closed
        Request req;
        Response resp;
        bool bad = !parse_request_head(head, req);
        if (!bad) {
            std::string cl = header_value(req.headers, "Content-Length");
            if (!cl.empty()) {
                std::string body;
                if (!rd.read_exact(size_t(std::atoi(cl.c_str())), body)) return;
                req.body = body;
            }
            resp = handle(site_, req);
        } else {
            log_note("server: malformed request");
            Request dummy;
            dummy.method = "GET"; dummy.target = "/../";
            resp = handle(site_, dummy);
        }
        bool close = bad || lower_s(header_value(req.headers, "Connection")) == "close" || req.version == "HTTP/1.0";
        resp.headers.emplace_back("Connection", close ? "close" : "keep-alive");
        std::string out = serialize_head(resp);
        if (req.method != "HEAD") out += resp.body;
        log_note("server: " + req.method + " " + req.target + " -> " + std::to_string(resp.status) + ", " +
                 std::to_string(resp.body.size()) + "-byte body" + (req.method == "HEAD" ? " (not sent for HEAD)" : "") +
                 (close ? ", closing connection" : ", connection kept open"));
        send_all(c, out);
        if (close) return;
    }
}

HttpClient::HttpClient(const std::string& host, uint16_t port, int timeout_ms)
    : sock_(tcp_connect(host, port, timeout_ms)), reader_(sock_, timeout_ms), host_(host + ":" + std::to_string(port)) {}

Request HttpClient::make(const std::string& method, const std::string& target) const {
    Request r;
    r.method = method;
    r.target = target;
    r.headers = {{"Host", host_}, {"User-Agent", "netproto-client/1.0"}, {"Accept", "*/*"}};
    return r;
}

namespace {
void show_block(const std::string& who, const std::string& text) {
    std::istringstream is(text);
    std::string l;
    while (std::getline(is, l)) {
        if (!l.empty() && l.back() == '\r') l.pop_back();
        if (l.empty()) continue;
        log_who(who, l);
    }
}
} // namespace

bool HttpClient::request(const Request& req, Response& resp, bool verbose) {
    if (!sock_.valid()) return false;
    std::string wire = serialize(req);
    if (verbose) show_block("C", wire.substr(0, wire.find("\r\n\r\n")));
    if (!send_all(sock_, wire)) return false;
    std::string head;
    if (!reader_.read_until("\r\n\r\n", head)) return false;
    if (!parse_response_head(head, resp)) return false;
    if (verbose) show_block("S", head);
    resp.body.clear();
    std::string cl = header_value(resp.headers, "Content-Length");
    if (req.method != "HEAD" && resp.status != 204 && resp.status != 304 && !cl.empty())
        if (!reader_.read_exact(size_t(std::atoi(cl.c_str())), resp.body)) return false;
    return true;
}

int run_http_demo(const Args& args) {
    heading("HTTP/1.1 (RFC 9112)");
    Site site = default_site();
    std::string root = args.get_string("root", "");
    site.root = root;
    HttpServer srv(site);
    if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind port"); return 1; }
    log_note("server on 127.0.0.1:" + std::to_string(srv.port()) + (root.empty() ? " (in-memory pages)" : ", files from " + root));
    int seconds = args.get_int("serve", 0);
    if (seconds > 0) {                                  // server-only mode: try it with curl
        log_note("serving for " + std::to_string(seconds) + " s, try: curl -i http://127.0.0.1:" + std::to_string(srv.port()) + "/");
        std::this_thread::sleep_for(std::chrono::seconds(seconds));
        return 0;
    }
    HttpClient cl("127.0.0.1", srv.port());
    if (!cl.connected()) { sayln("client cannot connect"); return 1; }
    Response r;
    struct Step { const char* note; std::string method, target; std::string conn; };
    std::vector<Step> steps = {
        {"GET a page (one persistent connection for all requests)", "GET", "/", ""},
        {"HEAD: same headers, no body", "HEAD", "/hello.txt", ""},
        {"GET a missing resource", "GET", "/missing.html", ""},
        {"POST is not implemented by this static server", "POST", "/", ""},
        {"last request asks the server to close", "GET", "/hello.txt", "close"},
    };
    for (const Step& s : steps) {
        sayln();
        log_note(s.note);
        Request q = cl.make(s.method, s.target);
        if (!s.conn.empty()) q.headers.emplace_back("Connection", s.conn);
        if (s.method == "POST") { q.body = "x=1"; q.headers.emplace_back("Content-Length", "3"); }
        if (!cl.request(q, r)) { sayln("request failed"); return 1; }
        if (!r.body.empty()) sayln(color::DIM + "   [body] " + printable(r.body.substr(0, r.body.find('\n'))) + color::RESET);
    }
    srv.stop();
    return 0;
}

} // namespace netproto::app::http
