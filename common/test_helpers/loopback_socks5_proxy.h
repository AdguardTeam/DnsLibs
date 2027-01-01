#pragma once

// In-process SOCKS5 proxy (RFC 1928, no authentication) bound to 127.0.0.1.
// It relays nothing: DNS queries sent through it, over CONNECT or UDP
// ASSOCIATE, are answered by a user-supplied handler whatever their target is.
// DnsLibs never sends loopback peers through a proxy (see
// ProxiedSocket::connect), so tests should use a documentation address such as
// 192.0.2.1:53 as the DNS server.
//
// Options make it refuse the datagrams that strict proxies refuse. Each
// control connection has its own worker thread, and every wait is a select()
// with a short timeout, so stop() joins promptly.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "common/defs.h"
#include "common/socket_address.h"

#include "loopback_dns_server.h" // detail:: socket helpers

namespace ag::test {

class LoopbackSocks5Proxy {
public:
    // Called from the worker threads. See detail::DnsReplyHandler.
    using Handler = detail::DnsReplyHandler;

    // Which datagrams the proxy drops. By default it accepts all of them.
    struct Options {
        // If UDP ASSOCIATE announces a non-zero port, accept only datagrams sent from that port.
        bool enforce_announced_port = false;
        // Accept a single source port per association: the one the first datagram came from.
        bool single_source_port = false;
    };

    enum Command : uint8_t {
        CMD_CONNECT = 1,
        CMD_UDP_ASSOCIATE = 3,
    };

    enum AddressType : uint8_t {
        AT_IPV4 = 1,
        AT_DOMAIN_NAME = 3,
        AT_IPV6 = 4,
    };

    // A request as it was on the wire, with the address in the text form.
    struct Request {
        uint8_t command;
        uint8_t address_type;
        std::string address;
        uint16_t port;
    };

    LoopbackSocks5Proxy(Handler handler, Options options)
            : m_handler(std::move(handler))
            , m_options(options) {
    }

    ~LoopbackSocks5Proxy() {
        stop();
    }

    LoopbackSocks5Proxy(const LoopbackSocks5Proxy &) = delete;
    LoopbackSocks5Proxy &operator=(const LoopbackSocks5Proxy &) = delete;

    // Binds 127.0.0.1:0, listens, starts the accept thread. port() is usable on
    // return. A failure is recorded via ADD_FAILURE (not ASSERT_*: those expand
    // to `co_return` under gtest_coro.h) and leaves the proxy stopped.
    void start() {
        if (m_running.load()) {
            return;
        }
        detail::ensure_winsock();
        m_listen_sock = detail::open_stream_socket();
        m_port = bind_loopback(m_listen_sock);
        if (m_port == 0 || ::listen(m_listen_sock, SOMAXCONN) != 0) {
            ADD_FAILURE() << "LoopbackSocks5Proxy: failed to listen on 127.0.0.1";
            detail::close_fd(m_listen_sock);
            m_port = 0;
            return;
        }
        m_running.store(true);
        m_thread = std::thread([this] {
            accept_loop();
        });
    }

    // Stops and joins all threads and closes all sockets. Idempotent.
    void stop() {
        if (!m_running.exchange(false)) {
            return;
        }
        m_thread.join();
        // Only the accept thread adds workers, so the list is final now.
        for (std::thread &worker : m_workers) {
            worker.join();
        }
        m_workers.clear();
        detail::close_fd(m_listen_sock);
    }

    uint16_t port() const {
        return m_port;
    }

    // All requests received so far. A request is recorded before it is replied to.
    std::vector<Request> requests() const {
        std::scoped_lock l(m_mutex);
        return m_requests;
    }

    // Number of datagrams that were not answered.
    size_t dropped_datagrams() const {
        return m_dropped_datagrams.load();
    }

    // Number of UDP associations whose control connection is open. An association
    // is counted before its request is replied to.
    size_t open_associations() const {
        std::scoped_lock l(m_mutex);
        return m_open_associations;
    }

    // Waits until exactly `count` associations are open. Returns false on timeout.
    bool wait_open_associations(size_t count, std::chrono::milliseconds timeout) {
        std::unique_lock l(m_mutex);
        return m_associations_changed.wait_for(l, timeout, [this, count] {
            return m_open_associations == count;
        });
    }

private:
    static constexpr uint8_t VERSION = 5;
    // Enough to tell the size of a header, see header_size().
    static constexpr size_t MIN_HEADER_SIZE = 5;

    // Binds `s` to an ephemeral port on 127.0.0.1. Returns the port, or 0 on failure.
    static uint16_t bind_loopback(detail::socket_type s) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (s == detail::invalid_socket() || ::bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
            return 0;
        }
        return detail::get_port(s);
    }

    // Requests and UDP headers share one layout: 3 bytes, address type, address,
    // port. Returns its size given the first MIN_HEADER_SIZE bytes, or 0 if the
    // address type is unknown.
    static size_t header_size(const std::vector<uint8_t> &data) {
        switch (data[3]) {
        case AT_IPV4:
            return 4 + 4 + 2;
        case AT_DOMAIN_NAME:
            return 4 + 1 + data[4] + 2;
        case AT_IPV6:
            return 4 + 16 + 2;
        default:
            return 0;
        }
    }

    static Request parse_request(const std::vector<uint8_t> &header) {
        ag::Uint8View address{header.data() + 4, header.size() - 4 - 2};
        return {
                .command = header[1],
                .address_type = header[3],
                .address = header[3] == AT_DOMAIN_NAME ? std::string(address.begin() + 1, address.end())
                                                       : ag::SocketAddress(address, 0).host_str(),
                .port = static_cast<uint16_t>(header[header.size() - 2] << 8 | header[header.size() - 1]),
        };
    }

    // Sends a "succeeded" reply with 127.0.0.1:`port` as the bound address.
    static bool send_success(detail::socket_type client, uint16_t port) {
        const uint8_t reply[] = {VERSION, 0, 0, AT_IPV4, 127, 0, 0, 1, static_cast<uint8_t>(port >> 8),
                static_cast<uint8_t>(port & 0xff)};
        return detail::send_exact(client, reply, sizeof(reply));
    }

    // Waits until `a` or `b` is readable. Returns false if the proxy is being stopped.
    bool wait_readable(detail::socket_type a, detail::socket_type b, fd_set &ready) const {
        while (m_running.load()) {
            FD_ZERO(&ready);
            FD_SET(a, &ready);
            FD_SET(b, &ready);
            timeval timeout{};
            timeout.tv_usec = 100 * 1000; // 100 ms
            int r = ::select(static_cast<int>(std::max(a, b)) + 1, &ready, nullptr, nullptr, &timeout);
            if (r != 0) {
                return r > 0;
            }
        }
        return false;
    }

    // Appends exactly `size` bytes to `out`. Returns false on EOF, error or stop().
    bool receive(detail::socket_type s, std::vector<uint8_t> &out, size_t size) const {
        fd_set ready;
        for (; size > 0; --size) {
            // One byte at a time, so that an incomplete message cannot block stop()
            uint8_t byte = 0;
            if (!wait_readable(s, s, ready) || !detail::recv_exact(s, &byte, 1)) {
                return false;
            }
            out.push_back(byte);
        }
        return true;
    }

    void accept_loop() {
        fd_set ready;
        while (wait_readable(m_listen_sock, m_listen_sock, ready)) {
            detail::socket_type client = ::accept(m_listen_sock, nullptr, nullptr);
            if (client == detail::invalid_socket()) {
                break;
            }
            m_workers.emplace_back([this, client] {
                serve_client(client);
                detail::close_fd(client);
            });
        }
    }

    void serve_client(detail::socket_type client) {
        static constexpr uint8_t NO_AUTHENTICATION[] = {VERSION, 0};
        std::vector<uint8_t> greeting;
        if (!receive(client, greeting, 2) || !receive(client, greeting, greeting[1])
                || !detail::send_exact(client, NO_AUTHENTICATION, sizeof(NO_AUTHENTICATION))) {
            return;
        }
        std::vector<uint8_t> header;
        if (!receive(client, header, MIN_HEADER_SIZE)) {
            return;
        }
        size_t size = header_size(header);
        if (size == 0 || !receive(client, header, size - header.size())) {
            return;
        }
        Request request = parse_request(header);
        {
            std::scoped_lock l(m_mutex);
            m_requests.push_back(request);
        }
        if (request.command == CMD_CONNECT) {
            serve_tunnel(client);
        } else if (request.command == CMD_UDP_ASSOCIATE) {
            serve_udp_association(client, request.port);
        }
    }

    // Answers one length-prefixed DNS query.
    void serve_tunnel(detail::socket_type client) {
        std::vector<uint8_t> length;
        std::vector<uint8_t> query;
        if (!send_success(client, m_port) || !receive(client, length, 2)
                || !receive(client, query, length[0] << 8 | length[1])) {
            return;
        }
        if (auto reply = detail::build_dns_reply(m_handler, query.data(), query.size())) {
            size_t size = reply->size();
            reply->insert(reply->begin(), {static_cast<uint8_t>(size >> 8), static_cast<uint8_t>(size & 0xff)});
            (void) detail::send_exact(client, reply->data(), reply->size());
        }
    }

    // Serves an association on a UDP socket of its own until `control` is closed.
    void serve_udp_association(detail::socket_type control, uint16_t announced_port) {
        detail::socket_type relay = detail::open_dgram_socket();
        uint16_t relay_port = bind_loopback(relay);
        if (relay_port == 0) {
            ADD_FAILURE() << "LoopbackSocks5Proxy: failed to bind a UDP socket";
            detail::close_fd(relay);
            return;
        }
        change_open_associations(1);
        std::optional<uint16_t> allowed_port;
        if (m_options.enforce_announced_port && announced_port != 0) {
            allowed_port = announced_port;
        }
        fd_set ready;
        bool open = send_success(control, relay_port);
        while (open && wait_readable(control, relay, ready)) {
            if (FD_ISSET(relay, &ready)) {
                serve_datagram(relay, allowed_port);
            } else {
                uint8_t ignored = 0;
                open = detail::recv_exact(control, &ignored, 1);
            }
        }
        detail::close_fd(relay);
        change_open_associations(-1);
    }

    // Answers one datagram or counts it as dropped.
    void serve_datagram(detail::socket_type relay, std::optional<uint16_t> &allowed_port) {
        std::vector<uint8_t> data(detail::MAX_DNS_PACKET);
        sockaddr_in client{};
        detail::socklen_type client_len = sizeof(client);
        auto n = ::recvfrom(relay, reinterpret_cast<char *>(data.data()), static_cast<int>(data.size()), 0,
                reinterpret_cast<sockaddr *>(&client), &client_len);
        if (n < 0) {
            return; // not a datagram: Windows reports a closed peer this way
        }
        data.resize(static_cast<size_t>(n));

        uint16_t port = ntohs(client.sin_port);
        if (m_options.single_source_port && !allowed_port.has_value()) {
            allowed_port = port;
        }
        std::optional<std::vector<uint8_t>> reply;
        size_t header = data.size() < MIN_HEADER_SIZE ? 0 : header_size(data);
        if (allowed_port.value_or(port) == port && header != 0 && header <= data.size()) {
            reply = detail::build_dns_reply(m_handler, data.data() + header, data.size() - header);
        }
        if (!reply.has_value()) {
            ++m_dropped_datagrams;
            return;
        }
        reply->insert(reply->begin(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(header));
        (void) ::sendto(relay, reinterpret_cast<const char *>(reply->data()), static_cast<int>(reply->size()), 0,
                reinterpret_cast<sockaddr *>(&client), client_len);
    }

    void change_open_associations(int delta) {
        std::scoped_lock l(m_mutex);
        m_open_associations += delta;
        m_associations_changed.notify_all();
    }

    Handler m_handler;
    Options m_options;
    uint16_t m_port{0};
    std::atomic_bool m_running{false};
    std::atomic_size_t m_dropped_datagrams{0};
    detail::socket_type m_listen_sock{detail::invalid_socket()};
    std::thread m_thread;
    std::vector<std::thread> m_workers;
    mutable std::mutex m_mutex; // guards the fields below
    std::condition_variable m_associations_changed;
    std::vector<Request> m_requests;
    size_t m_open_associations{0};
};

} // namespace ag::test
