// Offline tests of DNS over a SOCKS5 proxy, UDP ASSOCIATE in the first place.
// The test bodies run on the main thread, so waiting there never blocks the
// event loop. Sockets live in the fixture and are used and destroyed on the
// loop thread only.

#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <ldns/ldns.h>

#include "common/coro.h"
#include "common/utils.h"
#include "dns/common/event_loop.h"
#include "dns/net/aio_socket.h"
#include "dns/net/socket.h"
#include "dns/net/tcp_dns_buffer.h"

#include "dns_test_helpers.h"
#include "loopback_socks5_proxy.h"

namespace ag::dns::test {

using ag::test::LoopbackSocks5Proxy;

static constexpr Secs CONNECT_TIMEOUT{10};
static constexpr Secs RECEIVE_TIMEOUT{2};
static constexpr Secs CLOSE_TIMEOUT{10};

// Each socket sends one query, with an id and a name of its own.
static uint16_t query_id(size_t socket) {
    return 1000 + socket;
}

static std::string query_name(size_t socket) {
    return AG_FMT("q{}.example.org.", socket);
}

static Uint8Vector make_query(size_t socket, utils::TransportProtocol proto) {
    ldns_pkt_ptr packet{ldns_pkt_query_new(
            ldns_dname_new_frm_str(query_name(socket).c_str()), LDNS_RR_TYPE_A, LDNS_RR_CLASS_IN, LDNS_RD)};
    ldns_pkt_set_id(packet.get(), query_id(socket));
    ldns_buffer_ptr buffer{ldns_buffer_new(LDNS_MIN_BUFLEN)};
    EXPECT_EQ(LDNS_STATUS_OK, ldns_pkt2buffer_wire(buffer.get(), packet.get()));
    Uint8Vector query{ldns_buffer_begin(buffer.get()), ldns_buffer_current(buffer.get())};
    if (proto == utils::TP_TCP) {
        query.insert(query.begin(), {uint8_t(query.size() >> 8), uint8_t(query.size())});
    }
    return query;
}

// Returns what is wrong with the reply that `socket` got, or an empty string if it is the reply to its own query.
static std::string check_reply(size_t socket, const Uint8Vector &data) {
    ldns_pkt *raw = nullptr;
    if (ldns_wire2pkt(&raw, data.data(), data.size()) != LDNS_STATUS_OK) {
        return AG_FMT("Malformed reply of {} bytes", data.size());
    }
    ldns_pkt_ptr reply{raw};
    if (!ldns_pkt_qr(reply.get()) || ldns_pkt_qdcount(reply.get()) != 1 || ldns_pkt_ancount(reply.get()) != 1) {
        return "Not a reply with one question and one answer";
    }
    AllocatedPtr<char> name{ldns_rdf2str(ldns_rr_owner(ldns_rr_list_rr(ldns_pkt_question(reply.get()), 0)))};
    if (ldns_pkt_id(reply.get()) != query_id(socket) || name.get() != query_name(socket)) {
        return AG_FMT("Reply to another query: {} {}", ldns_pkt_id(reply.get()), name.get());
    }
    return {};
}

static coro::Task<Error<SocketError>> connect_socket(EventLoop *loop, AioSocket *socket, AddressVariant peer) {
    co_await loop->co_submit();
    co_return co_await socket->connect({loop, peer, CONNECT_TIMEOUT});
}

// Accumulates one DNS message, either a datagram or a length-prefixed one.
struct Message {
    utils::TransportProtocol proto;
    TcpDnsBuffer buffer;
    std::optional<Uint8Vector> packet;

    static bool on_read(void *arg, Uint8View data) {
        auto *self = (Message *) arg;
        if (self->proto == utils::TP_UDP) {
            self->packet.emplace(data.begin(), data.end());
        } else {
            self->buffer.store(data);
            self->packet = self->buffer.extract_packet();
        }
        return !self->packet.has_value();
    }
};

// Returns an error description, or an empty string if `socket` received the reply to its own query.
// Must be started on the loop thread.
static coro::Task<std::string> receive_reply(AioSocket *socket, size_t index) {
    Message message{.proto = socket->get_underlying()->get_protocol()};
    if (auto error = co_await socket->receive({Message::on_read, &message}, RECEIVE_TIMEOUT)) {
        co_return error->str();
    }
    co_return message.packet.has_value() ? check_reply(index, *message.packet) : "Closed without a reply";
}

class OutboundSocksProxyTest : public ::testing::Test {
protected:
    void SetUp() override {
        m_loop = EventLoop::create();
        m_loop->start();
    }

    void TearDown() override {
        run_on_loop([this] {
            m_sockets.clear();
            m_factory->deinit();
            m_factory.reset();
        });
        m_loop->stop();
        m_loop->join();
    }

    void run_on_loop(std::function<void()> func) {
        m_loop->async(std::move(func)).get();
    }

    void start_proxy(LoopbackSocks5Proxy::Options options) {
        m_proxy = std::make_unique<LoopbackSocks5Proxy>(
                [](const ldns_pkt &request) {
                    ldns_pkt_ptr reply = ag::test::make_base_reply(request);
                    ag::test::add_a_answer(reply.get(), ldns_rr_list_rr(ldns_pkt_question(&request), 0));
                    return reply;
                },
                options);
        m_proxy->start();
        m_settings = {OutboundProxyProtocol::SOCKS5_UDP, "127.0.0.1", m_proxy->port()};
        m_factory = std::make_unique<SocketFactory>(SocketFactory::Parameters{
                .loop = *m_loop,
                .oproxy = {.settings = &m_settings},
                .enable_route_resolver = false,
        });
    }

    // Opens `count` sockets and waits for all of them. Returns false if some of them failed to connect.
    bool open_sockets(utils::TransportProtocol proto, size_t count) {
        std::vector<std::future<Error<SocketError>>> results;
        for (size_t i = 0; i < count; ++i) {
            m_sockets.push_back(std::make_unique<AioSocket>(m_factory->make_socket({proto})));
            results.push_back(coro::to_future(
                    connect_socket(m_loop.get(), m_sockets.back().get(), SocketAddress("192.0.2.1", 53))));
        }
        bool ok = true;
        for (auto &result : results) {
            Error<SocketError> error = result.get();
            EXPECT_FALSE(error) << error->str();
            ok = ok && !error;
        }
        return ok;
    }

    // Sends a query through each of the sockets [first, last), then receives all the replies. A socket can take part
    // in one exchange only: the timeout of receive() still fires after the reply, and it closes the connection.
    void exchange(size_t first, size_t last) {
        std::vector<std::future<std::string>> results;
        // A proxied socket discards what arrives while nobody is receiving. Within one loop task nothing can arrive
        // between the first send and the last receive.
        run_on_loop([this, first, last, &results] {
            for (size_t i = first; i < last; ++i) {
                Uint8Vector query = make_query(i, m_sockets[i]->get_underlying()->get_protocol());
                auto error = m_sockets[i]->send({query.data(), query.size()});
                EXPECT_FALSE(error) << error->str();
            }
            for (size_t i = first; i < last; ++i) {
                results.push_back(coro::to_future(receive_reply(m_sockets[i].get(), i)));
            }
        });
        for (size_t i = first; i < last; ++i) {
            EXPECT_EQ("", results[i - first].get()) << "socket " << i;
        }
    }

    void close_sockets(size_t first, size_t last) {
        run_on_loop([this, first, last] {
            for (size_t i = first; i < last; ++i) {
                m_sockets[i].reset();
            }
        });
    }

    EventLoopPtr m_loop;
    std::unique_ptr<LoopbackSocks5Proxy> m_proxy;
    OutboundProxySettings m_settings;
    std::unique_ptr<SocketFactory> m_factory;
    std::vector<std::unique_ptr<AioSocket>> m_sockets;
};

// RFC 1928, section 6: a client that does not know which address it will send from must announce all zeros.
TEST_F(OutboundSocksProxyTest, UdpAssociateAnnouncesZeros) {
    start_proxy({.enforce_announced_port = true});
    ASSERT_TRUE(open_sockets(utils::TP_UDP, 1));

    auto requests = m_proxy->requests();
    ASSERT_EQ(1u, requests.size());
    EXPECT_EQ(LoopbackSocks5Proxy::CMD_UDP_ASSOCIATE, requests[0].command);
    EXPECT_EQ(LoopbackSocks5Proxy::AT_IPV4, requests[0].address_type);
    EXPECT_EQ("0.0.0.0", requests[0].address);
    EXPECT_EQ(0, requests[0].port);

    exchange(0, 1);
    EXPECT_EQ(0u, m_proxy->dropped_datagrams());
}

// All sockets are open at once, so each of them has a source port of its own.
TEST_F(OutboundSocksProxyTest, SingleSourcePortSimultaneousSockets) {
    start_proxy({.single_source_port = true});
    ASSERT_TRUE(open_sockets(utils::TP_UDP, 8));
    exchange(0, 8);
    EXPECT_EQ(0u, m_proxy->dropped_datagrams());
}

TEST_F(OutboundSocksProxyTest, SingleSourcePortClosingSockets) {
    start_proxy({.single_source_port = true});
    ASSERT_TRUE(open_sockets(utils::TP_UDP, 3));
    EXPECT_NE(0u, m_proxy->open_associations());
    exchange(0, 1);

    close_sockets(0, 1);
    exchange(1, 3);
    EXPECT_EQ(0u, m_proxy->dropped_datagrams());

    close_sockets(1, 3);
    EXPECT_TRUE(m_proxy->wait_open_associations(0, CLOSE_TIMEOUT)) << m_proxy->open_associations() << " still open";
}

TEST_F(OutboundSocksProxyTest, PermissiveProxy) {
    start_proxy({});
    ASSERT_TRUE(open_sockets(utils::TP_UDP, 3));
    exchange(0, 3);
    EXPECT_EQ(0u, m_proxy->dropped_datagrams());
}

// Only UDP ASSOCIATE announces zeros: CONNECT needs the real target.
TEST_F(OutboundSocksProxyTest, ConnectCarriesTarget) {
    start_proxy({});
    ASSERT_TRUE(open_sockets(utils::TP_TCP, 1));

    auto requests = m_proxy->requests();
    ASSERT_EQ(1u, requests.size());
    EXPECT_EQ(LoopbackSocks5Proxy::CMD_CONNECT, requests[0].command);
    EXPECT_EQ(LoopbackSocks5Proxy::AT_IPV4, requests[0].address_type);
    EXPECT_EQ("192.0.2.1", requests[0].address);
    EXPECT_EQ(53, requests[0].port);

    exchange(0, 1);
}

// DoQ may send to a candidate that is still connecting. Such a datagram is lost, but the connection is not.
TEST_F(OutboundSocksProxyTest, SendWhileAssociationIsPending) {
    start_proxy({});
    m_sockets.push_back(std::make_unique<AioSocket>(m_factory->make_socket({utils::TP_UDP})));

    std::future<Error<SocketError>> connected;
    // Within one loop task the association can't be established between connect() and send()
    run_on_loop([this, &connected] {
        AioSocket *socket = m_sockets[0].get();
        connected = coro::to_future([](EventLoop *loop, AioSocket *socket) -> coro::Task<Error<SocketError>> {
            co_return co_await socket->connect({loop, SocketAddress("192.0.2.1", 53), CONNECT_TIMEOUT});
        }(m_loop.get(), socket));
        Uint8Vector query = make_query(0, utils::TP_UDP);
        auto error = socket->send({query.data(), query.size()});
        EXPECT_FALSE(error) << error->str();
    });
    Error<SocketError> error = connected.get();
    ASSERT_FALSE(error) << error->str();

    exchange(0, 1);
    EXPECT_EQ(0u, m_proxy->dropped_datagrams());
}

} // namespace ag::dns::test
