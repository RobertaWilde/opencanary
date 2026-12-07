"""Exercise the production listener factories with deterministic time."""

import json
import struct
from unittest.mock import Mock

import pytest
from twisted.internet.error import ConnectionDone
from twisted.internet.protocol import Factory, Protocol
from twisted.internet.task import Clock
from twisted.internet.testing import StringTransport
from twisted.python.failure import Failure

from opencanary.config import Config, ConfigException
from opencanary.logger import PyLogger
from opencanary.modules.mongodb import CanaryMongoDB
from opencanary.modules.mssql import MSSQL, MSSQLProtocol
from opencanary.modules.mysql import CanaryMySQL
from opencanary.modules.rdp import CanaryRDP
from opencanary.modules.resource_limits import BoundedConnectionFactory
from opencanary.modules.tcpbanner import CanaryTCPBanner
from opencanary.modules.vnc import CanaryVNC

SERVICES = [
    ("rdp", CanaryRDP),
    ("vnc", CanaryVNC),
    ("mongodb", CanaryMongoDB),
    ("mysql", CanaryMySQL),
    ("mssql", MSSQL),
    ("tcpbanner_1", CanaryTCPBanner),
]


def listener_factory(service_class, settings=None):
    settings = {"tcpbanner_1.enabled": True, **(settings or {})}
    config = Mock()
    config.getVal.side_effect = lambda key, default=None: settings.get(key, default)
    service = service_class(config=config, logger=Mock(spec=PyLogger))
    listener = service.getService()
    if isinstance(listener, list):
        listener = listener[0]
    factory = listener.args[1]
    factory.reactor = Clock()
    return factory


def connect(factory):
    protocol = factory.buildProtocol(None)
    if protocol is not None:
        protocol.makeConnection(StringTransport())
    return protocol


@pytest.mark.parametrize("prefix,service_class", SERVICES)
@pytest.mark.parametrize("configured_limit", [None, 2])
def test_connection_limit_and_release(prefix, service_class, configured_limit):
    default_limit = 10 if service_class is CanaryMongoDB else 32
    limit = default_limit if configured_limit is None else configured_limit
    settings = {} if configured_limit is None else {prefix + ".max_connections": limit}
    factory = listener_factory(service_class, settings)
    protocols = [connect(factory) for _ in range(limit)]
    assert all(protocols)
    assert factory.connectionCount == limit
    assert connect(factory) is None

    protocols.pop().connectionLost(Failure(ConnectionDone()))
    assert factory.connectionCount == limit - 1
    assert connect(factory) is not None
    assert factory.connectionCount == limit


@pytest.mark.parametrize(
    "prefix,service_class,default_timeout",
    [
        ("rdp", CanaryRDP, 30),
        ("vnc", CanaryVNC, 20),
        ("mongodb", CanaryMongoDB, 1800),
        ("mysql", CanaryMySQL, 10),
        ("mssql", MSSQL, 15),
        ("tcpbanner_1", CanaryTCPBanner, 60),
    ],
)
@pytest.mark.parametrize("configured_timeout", [None, 2.5])
def test_idle_connections_expire(
    prefix, service_class, default_timeout, configured_timeout
):
    settings = {}
    if configured_timeout is not None:
        settings[prefix + ".timeout"] = configured_timeout
    factory = listener_factory(service_class, settings)
    timeout = default_timeout if configured_timeout is None else configured_timeout
    assert factory.timeout == timeout
    protocol = connect(factory)
    factory.reactor.advance(timeout - 0.1)
    assert not protocol.transport.disconnecting
    factory.reactor.advance(0.1)
    assert protocol.transport.disconnected
    assert factory.reactor.getDelayedCalls() == []
    protocol.connectionLost(Failure(ConnectionDone()))
    assert factory.connectionCount == 0


@pytest.mark.parametrize(
    "settings,deadline",
    [
        ({}, None),
        ({"tcpbanner_1.timeout": 20}, 20),
        ({"tcpbanner_1.max_duration": 20}, 20),
    ],
)
def test_banner_keepalive_only_expires_with_an_explicit_deadline(settings, deadline):
    factory = listener_factory(
        CanaryTCPBanner, {"tcpbanner_1.keep_alive.enabled": True, **settings}
    )
    protocol = factory.buildProtocol(None)
    transport = StringTransport()
    transport.getHandle = Mock()
    transport.setTcpKeepAlive = Mock()
    protocol.makeConnection(transport)
    if deadline is None:
        protocol.dataReceived(b"hello")
        factory.reactor.advance(7200)
        assert not transport.disconnecting
        assert factory.reactor.getDelayedCalls() == []
    else:
        factory.reactor.advance(deadline - 1)
        assert not transport.disconnecting
        factory.reactor.advance(1)
        assert transport.disconnected


@pytest.mark.parametrize("prefix,service_class", SERVICES)
def test_disconnect_cancels_timers_and_clears_buffers(prefix, service_class):
    factory = listener_factory(service_class)
    protocol = connect(factory)
    inner = protocol.wrappedProtocol
    protocol.connectionLost(Failure(ConnectionDone()))
    assert factory.reactor.getDelayedCalls() == []
    assert factory.connectionCount == 0
    if hasattr(inner, "_buffer"):
        assert inner._buffer == b""
    if hasattr(inner, "buffer"):
        assert inner.buffer == b""


@pytest.mark.parametrize("prefix,service_class", SERVICES)
def test_active_connections_still_have_absolute_deadline(prefix, service_class):
    factory = listener_factory(service_class, {prefix + ".max_duration": 25})
    protocol = connect(factory)
    # Isolate the wrapper's lifetime policy from individual wire protocols.
    protocol.wrappedProtocol.dataReceived = Mock(
        side_effect=lambda data: protocol.reset_idle_timeout()
    )
    for _ in range(3):
        factory.reactor.advance(8)
        protocol.dataReceived(b"x")
        assert not protocol.transport.disconnecting
    factory.reactor.advance(1)
    assert protocol.transport.disconnected
    assert factory.reactor.getDelayedCalls() == []


@pytest.mark.parametrize(
    "prefix,service_class",
    [(prefix, cls) for prefix, cls in SERVICES if cls in (CanaryRDP, CanaryVNC)],
)
def test_default_deadline_cannot_be_extended(prefix, service_class):
    factory = listener_factory(service_class)
    protocol = connect(factory)
    protocol.wrappedProtocol.dataReceived = Mock()
    for _ in range(7):
        factory.reactor.advance(8)
        protocol.dataReceived(b"x")
    factory.reactor.advance(4)
    assert protocol.transport.disconnected


@pytest.mark.parametrize("service_class", [CanaryMySQL, MSSQL])
def test_slow_sql_packets_obey_configured_deadline(service_class):
    prefix = "mysql" if service_class is CanaryMySQL else "mssql"
    settings = {prefix + ".max_duration": 60}
    if service_class is MSSQL:
        settings["mssql.timeout"] = 90
    factory = listener_factory(service_class, settings)
    protocol = connect(factory)
    # Valid headers for incomplete MySQL auth / TDS prelogin messages.
    header = (
        b"\xfc\xff\x00\x01"
        if service_class is CanaryMySQL
        else struct.pack(">BBHHBB", 18, 1, 65535, 0, 1, 0)
    )
    protocol.dataReceived(header)
    for _ in range(6):
        factory.reactor.advance(9)
        protocol.dataReceived(b"\x00")
        assert not protocol.transport.disconnecting
    factory.reactor.advance(6)
    assert protocol.transport.disconnected


def test_mysql_receive_buffer_is_bounded():
    protocol = connect(listener_factory(CanaryMySQL))
    protocol.dataReceived(b"x" * 65537)
    assert protocol.transport.disconnected
    assert protocol.wrappedProtocol._buffer == b""


def test_mssql_accepts_coalesced_reads_across_maximum_packet_boundary():
    protocol = connect(listener_factory(MSSQL))
    inner = protocol.wrappedProtocol
    inner.process = Mock()
    first = struct.pack(">BBHHBB", 18, 1, 65535, 0, 1, 0) + b"x" * (65535 - 8)
    second = inner.build_packet(MSSQLProtocol.NMAP_PROBE_1)

    protocol.dataReceived(first[:-1])
    assert len(inner._buffer) == 65534
    inner.process.assert_not_called()

    protocol.dataReceived(first[-1:] + second[:3])
    assert not protocol.transport.disconnecting
    assert inner.process.call_args.args[0].payload == first[8:]
    assert inner._buffer == second[:3]

    protocol.dataReceived(second[3:] + second)
    assert inner.process.call_count == 3
    assert inner._buffer == b""


def test_mssql_rejects_a_packet_shorter_than_its_header():
    protocol = connect(listener_factory(MSSQL))
    protocol.dataReceived(struct.pack(">BBHHBB", 18, 1, 7, 0, 1, 0))
    assert protocol.transport.disconnected
    assert protocol.wrappedProtocol._buffer == b""


def test_mysql_rejects_oversized_declared_length_without_buffering_payload():
    protocol = connect(listener_factory(CanaryMySQL))
    protocol.dataReceived(b"\xff\xff\xff\x01")
    assert protocol.transport.disconnected
    assert protocol.wrappedProtocol._buffer == b""


@pytest.mark.parametrize("limit", [16 * 1024 * 1024, 2048])
def test_mongodb_rejects_large_messages_and_bounds_memory(limit):
    settings = {} if limit == 16 * 1024 * 1024 else {"mongodb.max_buffer_size": limit}
    factory = listener_factory(CanaryMongoDB, settings)
    assert factory.wrappedFactory.max_buffer_size == limit
    protocol = connect(factory)
    protocol.dataReceived(struct.pack("<IIII", limit + 1, 1, 0, 2013))
    assert protocol.transport.disconnected
    assert protocol.wrappedProtocol.buffer == b""

    protocol = connect(factory)
    protocol.dataReceived(b"x" * (limit + 1))
    assert protocol.transport.disconnected
    assert protocol.wrappedProtocol.buffer == b""


@pytest.mark.parametrize("option", ["max_connections", "timeout", "max_duration"])
@pytest.mark.parametrize("value", [-1, None, True, float("inf"), float("nan"), "bad"])
def test_invalid_limits_are_rejected(option, value):
    with pytest.raises(ConfigException):
        listener_factory(CanaryRDP, {"rdp." + option: value})


def test_fractional_connection_limit_is_rejected():
    with pytest.raises(ConfigException):
        listener_factory(CanaryRDP, {"rdp.max_connections": 1.5})


@pytest.mark.parametrize("configured", [False, True])
def test_service_defaults_and_configuration_precedence(configured):
    config = Mock()
    settings = (
        {"test.max_connections": 1, "test.timeout": 5, "test.max_duration": 20}
        if configured
        else {}
    )
    config.getVal.side_effect = lambda key, default=None: settings.get(key, default)
    wrapped = Factory()
    wrapped.protocol = Protocol
    factory = BoundedConnectionFactory(
        wrapped,
        config,
        "test",
        default_max_connections=2,
        default_timeout=15,
        default_max_duration=40,
    )
    factory.reactor = Clock()
    limit, timeout, duration = (1, 5, 20) if configured else (2, 15, 40)
    assert (factory.connectionLimit, factory.timeout, factory.max_duration) == (
        limit,
        timeout,
        duration,
    )
    protocols = [connect(factory) for _ in range(limit)]
    assert connect(factory) is None
    factory.reactor.advance(timeout)
    assert all(protocol.transport.disconnected for protocol in protocols)

    for protocol in protocols:
        protocol.connectionLost(Failure(ConnectionDone()))
    protocol = connect(factory)
    elapsed = 0
    while elapsed + timeout / 2 < duration:
        factory.reactor.advance(timeout / 2)
        elapsed += timeout / 2
        protocol.dataReceived(b"x")
        assert not protocol.transport.disconnecting
    factory.reactor.advance(duration - elapsed)
    assert protocol.transport.disconnected


@pytest.mark.parametrize(
    "defaults",
    [
        {"default_max_connections": 1.5},
        {"default_timeout": 0},
        {"default_max_duration": float("inf")},
    ],
)
def test_service_defaults_are_validated(defaults):
    config = Mock()
    config.getVal.side_effect = lambda key, default=None: default
    with pytest.raises(ConfigException):
        BoundedConnectionFactory(Factory(), config, "test", **defaults)


@pytest.mark.parametrize("service_class", [CanaryMongoDB, MSSQL, CanaryTCPBanner])
def test_persistent_services_have_no_default_lifetime_limit(service_class):
    factory = listener_factory(service_class)
    assert factory.max_duration == 0
    protocol = connect(factory)
    inner = protocol.wrappedProtocol
    if service_class is CanaryMongoDB:
        body = b"\x00\x00\x00\x00\x00" + inner.encode_bson({"hello": 1})
        message = struct.pack("<IIII", 16 + len(body), 1, 0, 2013) + body
    elif service_class is MSSQL:
        message = inner.build_packet(MSSQLProtocol.NMAP_PROBE_1)
    else:
        message = b"monitoring\n"
    assert protocol._deadline_call is None
    interval = 11 if service_class is CanaryMongoDB else 9
    for _ in range(120):
        factory.reactor.advance(interval)
        protocol.dataReceived(message)
        assert not protocol.transport.disconnecting
    assert factory.connectionCount == 1
    # Removing the lifetime limit preserves idle expiry and slot cleanup.
    factory.reactor.advance(factory.timeout)
    assert protocol.transport.disconnected
    protocol.connectionLost(Failure(ConnectionDone()))
    assert factory.connectionCount == 0
    assert factory.reactor.getDelayedCalls() == []


@pytest.mark.parametrize("service_class,timeout", [(CanaryMongoDB, 30), (MSSQL, 15)])
def test_incomplete_packets_do_not_extend_idle_timeout(service_class, timeout):
    factory = listener_factory(service_class)
    protocol = connect(factory)
    protocol.dataReceived(b"\x00")
    factory.reactor.advance(timeout - 1)
    protocol.dataReceived(b"\x00")
    assert not protocol.transport.disconnecting
    factory.reactor.advance(1)
    assert protocol.transport.disconnected
    protocol.connectionLost(Failure(ConnectionDone()))
    assert factory.connectionCount == 0


def test_mongodb_completed_message_cancels_frame_timeout():
    factory = listener_factory(CanaryMongoDB)
    protocol = connect(factory)
    inner = protocol.wrappedProtocol
    body = b"\x00\x00\x00\x00\x00" + inner.encode_bson({"hello": 1})
    message = struct.pack("<IIII", 16 + len(body), 1, 0, 2013) + body
    protocol.dataReceived(message[:4])
    factory.reactor.advance(29)
    protocol.dataReceived(message[4:])
    factory.reactor.advance(2)
    assert not protocol.transport.disconnecting
    assert len(factory.reactor.getDelayedCalls()) == 1


@pytest.mark.parametrize("prefix,service_class", SERVICES)
def test_zero_configuration_disables_lifetime_limit(prefix, service_class):
    factory = listener_factory(service_class, {prefix + ".max_duration": 0})
    protocol = connect(factory)
    protocol.wrappedProtocol.dataReceived = Mock(
        side_effect=lambda data: protocol.reset_idle_timeout()
    )
    assert protocol._deadline_call is None
    for _ in range(20):
        factory.reactor.advance(9)
        protocol.dataReceived(b"x")
        assert not protocol.transport.disconnecting
    protocol.connectionLost(Failure(ConnectionDone()))
    assert factory.reactor.getDelayedCalls() == []


@pytest.mark.parametrize("option", ["max_connections", "timeout"])
def test_zero_connection_cap_or_idle_timeout_is_rejected(option):
    with pytest.raises(ConfigException):
        listener_factory(CanaryRDP, {"rdp." + option: 0})


@pytest.mark.parametrize(
    "option,value",
    [("max_connections", 0), ("timeout", None), ("max_duration", -1)],
)
def test_startup_config_reports_invalid_limit_on_second_banner(tmp_path, option, value):
    invalid_key = f"tcpbanner_2.{option}"
    path = tmp_path / "opencanary.conf"
    path.write_text(
        json.dumps(
            {
                "tcpbanner.enabled": True,
                "tcpbanner_1.enabled": True,
                "tcpbanner_1.max_connections": 2,
                "tcpbanner_2.enabled": True,
                "tcpbanner_2.keep_alive.enabled": True,
                invalid_key: value,
            }
        )
    )
    errors = Config(str(path)).checkValues()
    assert [error.key for error in errors] == [invalid_key]
