#pragma once
// ============================================================================
// http.hpp - HTTP/1.1 server and client (RFC 9112 message syntax, RFC 9110 semantics)
//
// A request is "METHOD target HTTP/1.1", header lines, an empty line and an optional
// body sized by Content-Length. A response is the status line, headers, empty line,
// body. HTTP/1.1 connections are persistent: the server keeps the socket open for
// more requests until either side sends "Connection: close" or the idle time runs
// out. HEAD returns the headers GET would have returned, without the body.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace netproto::app::http {

using Headers = std::vector<std::pair<std::string, std::string>>;

struct Request {
    std::string method, target, version = "HTTP/1.1";
    Headers headers;
    std::string body;
};
struct Response {
    int status = 0;
    std::string reason, version;
    Headers headers;
    std::string body;
};

std::string header_value(const Headers& h, const std::string& name);       // case-insensitive, "" if absent
std::string serialize(const Request& r);
std::string serialize_head(const Response& r);                              // status line + headers + blank line
bool parse_request_head(const std::string& head, Request& r);               // head = text up to and incl. blank line
bool parse_response_head(const std::string& head, Response& r);
std::string mime_for(const std::string& path);
std::string status_reason(int code);

// Site content: in-memory pages first, then files below `root` (if set).
struct Site {
    std::map<std::string, std::string> pages;     // "/index.html" -> body
    std::string root;
};
Site default_site();
// Builds the response for a request (404, 405, 400 handled here). Pure function, testable.
Response handle(const Site& site, const Request& req);

class HttpServer {
public:
    explicit HttpServer(Site site, int idle_ms = 1500) : site_(std::move(site)), idle_ms_(idle_ms) {}
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    void connection(Socket& c, const std::atomic<bool>& stop);
    Site site_;
    int idle_ms_;
    Socket listener_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

// Client over one persistent connection.
class HttpClient {
public:
    HttpClient(const std::string& host, uint16_t port, int timeout_ms = 2000);
    bool connected() const { return sock_.valid(); }
    // Sends the request; shows the raw text when verbose. Returns false on I/O error.
    bool request(const Request& req, Response& resp, bool verbose = true);
    bool get(const std::string& target, Response& resp, bool verbose = true) { return request(make("GET", target), resp, verbose); }
    Request make(const std::string& method, const std::string& target) const;

private:
    Socket sock_;
    LineReader reader_;
    std::string host_;
};

int run_http_demo(const Args& args);

} // namespace netproto::app::http
