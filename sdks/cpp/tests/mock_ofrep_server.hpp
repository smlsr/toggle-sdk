// SPDX-License-Identifier: MIT
#pragma once

#include <atomic>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "toggle/transport.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace toggle::test_support {

// Programmable in-process mock IHttpTransport for deterministic zero-socket tests.
class MockHttpTransport final : public IHttpTransport {
 public:
  using Handler = std::function<HttpResponse(const HttpRequest&)>;

  explicit MockHttpTransport(Handler handler) : handler_(std::move(handler)) {}

  HttpResponse Send(const HttpRequest& request) override {
    {
      std::lock_guard<std::mutex> lock(mu_);
      requests_.push_back(request);
    }
    return handler_(request);
  }

  std::vector<HttpRequest> Requests() const {
    std::lock_guard<std::mutex> lock(mu_);
    return requests_;
  }

  size_t RequestCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return requests_.size();
  }

 private:
  Handler handler_;
  mutable std::mutex mu_;
  std::vector<HttpRequest> requests_;
};

// Minimal single-connection loopback HTTP/1.1 test server to verify real libcurl / WinHTTP / Qt
// wire-level HTTP transport behavior end-to-end without external network dependencies.
class LoopbackHttpServer {
 public:
  struct IncomingRequest {
    std::string method;
    std::string path;
    std::map<std::string, std::string> headers;
    std::string body;
  };
  struct OutgoingResponse {
    int status_code = 200;
    std::map<std::string, std::string> headers;
    std::string body;
  };
  using RequestHandler = std::function<OutgoingResponse(const IncomingRequest&)>;

  explicit LoopbackHttpServer(RequestHandler handler) : handler_(std::move(handler)) {
#if defined(_WIN32)
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt),
               sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

    socklen_t len = sizeof(addr);
    ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
    ::listen(listen_fd_, 16);

    running_.store(true);
    thread_ = std::thread([this]() { ServeLoop(); });
  }

  ~LoopbackHttpServer() { Stop(); }

  void Stop() {
    if (!running_.exchange(false)) return;
    if (thread_.joinable()) {
      thread_.join();
    }
    CloseSocket(listen_fd_);
    listen_fd_ = kInvalidSocket;
  }

  std::string BaseUrl() const { return "http://127.0.0.1:" + std::to_string(port_); }

 private:
#if defined(_WIN32)
  using SocketHandle = SOCKET;
  static constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
  static void CloseSocket(SocketHandle s) {
    if (s != INVALID_SOCKET) ::closesocket(s);
  }
#else
  using SocketHandle = int;
  static constexpr SocketHandle kInvalidSocket = -1;
  static void CloseSocket(SocketHandle s) {
    if (s >= 0) ::close(s);
  }
#endif

  void ServeLoop() {
    while (running_.load()) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(listen_fd_, &rfds);
      timeval tv{};
      tv.tv_sec = 0;
      tv.tv_usec = 50000;  // 50ms wakeup interval so Stop() never blocks on Linux/macOS/Windows
#if defined(_WIN32)
      const int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
      const int ready = ::select(static_cast<int>(listen_fd_) + 1, &rfds, nullptr, nullptr, &tv);
#endif
      if (ready <= 0) {
        continue;
      }
      sockaddr_in client_addr{};
      socklen_t client_len = sizeof(client_addr);
      SocketHandle conn =
          ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
      if (conn == kInvalidSocket) {
        if (!running_.load()) break;
        continue;
      }
      HandleConnection(conn);
      CloseSocket(conn);
    }
  }

  void HandleConnection(SocketHandle conn) {
    std::string raw;
    char buf[4096];
    size_t header_end = std::string::npos;
    size_t content_length = 0;

    while (true) {
      const auto n = ::recv(conn, buf, sizeof(buf), 0);
      if (n <= 0) break;
      raw.append(buf, static_cast<size_t>(n));
      if (header_end == std::string::npos) {
        header_end = raw.find("\r\n\r\n");
        if (header_end != std::string::npos) {
          std::istringstream iss(raw.substr(0, header_end));
          std::string line;
          std::getline(iss, line);
          while (std::getline(iss, line)) {
            const size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string k = line.substr(0, colon);
            for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (k == "content-length") {
              content_length = static_cast<size_t>(std::stoul(line.substr(colon + 1)));
            }
          }
        }
      }
      if (header_end != std::string::npos && raw.size() >= header_end + 4 + content_length) {
        break;
      }
    }

    if (header_end == std::string::npos) return;

    IncomingRequest req;
    std::istringstream iss(raw.substr(0, header_end));
    std::string start_line;
    std::getline(iss, start_line);
    {
      std::istringstream sl(start_line);
      sl >> req.method >> req.path;
    }
    std::string line;
    while (std::getline(iss, line)) {
      const size_t colon = line.find(':');
      if (colon == std::string::npos) continue;
      std::string k = line.substr(0, colon);
      std::string v = line.substr(colon + 1);
      for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
      while (!v.empty() && (v.back() == '\r' || v.back() == '\n')) v.pop_back();
      req.headers[k] = v;
    }
    req.body = raw.substr(header_end + 4, content_length);

    OutgoingResponse resp = handler_(req);
    std::ostringstream out;
    out << "HTTP/1.1 " << resp.status_code << " OK\r\n";
    out << "Content-Length: " << resp.body.size() << "\r\n";
    out << "Connection: close\r\n";
    for (const auto& [hk, hv] : resp.headers) {
      out << hk << ": " << hv << "\r\n";
    }
    out << "\r\n" << resp.body;
    const std::string wire = out.str();
    ::send(conn, wire.data(), static_cast<int>(wire.size()), 0);
  }

  RequestHandler handler_;
  SocketHandle listen_fd_ = kInvalidSocket;
  uint16_t port_ = 0;
  std::atomic<bool> running_{false};
  std::thread thread_;
};

}  // namespace toggle::test_support
