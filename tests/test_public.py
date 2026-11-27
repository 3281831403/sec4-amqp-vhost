"""Public acceptance tests for the virtual host permission helpers."""

import pytest

from amqpv import (
    authorize,
    check_vhost,
    check_write,
    parse_permissions,
    perm_batch,
)

READ_ONLY = {"user": "audit", "vhost": "/prod", "read": "r.*"}
TRADER = {"user": "trader", "vhost": "/prod", "write": "q.*", "read": "r.*"}


def test_public_parse_permissions_keeps_the_three_classes_apart():
    parsed = parse_permissions(TRADER)

    assert parsed["user"] == "trader"
    assert parsed["vhost"] == "/prod"
    assert parsed["configure"] == ""
    assert parsed["write"] == "q.*"
    assert parsed["read"] == "r.*"

    read_only = parse_permissions(READ_ONLY)
    assert read_only["write"] == ""

    with pytest.raises(ValueError):
        parse_permissions({"user": "ghost"})


def test_public_vhost_check_isolates_each_virtual_host():
    record = parse_permissions(READ_ONLY)

    assert check_vhost({"vhost": "/prod"}, record) is True
    assert check_vhost({"vhost": "/staging"}, record) is False


def test_public_write_permission_follows_the_write_class():
    read_only = parse_permissions(READ_ONLY)
    assert check_write({"vhost": "/prod", "name": "r.orders"}, read_only) is False

    trader = parse_permissions(TRADER)
    assert check_write({"vhost": "/prod", "name": "q.orders"}, trader) is True
    assert check_write({"vhost": "/prod", "name": "r.orders"}, trader) is False


def test_public_authorize_returns_a_verdict():
    users = {"trader": TRADER}

    allowed = authorize(
        {"user": "trader", "vhost": "/prod", "action": "write", "resource": "q.orders"},
        users,
    )
    assert allowed["allowed"] is True

    denied = authorize(
        {"user": "trader", "vhost": "/staging", "action": "write", "resource": "q.orders"},
        users,
    )
    assert denied["allowed"] is False


def test_public_batch_keeps_two_requests_independent():
    users = {"reader": {"user": "reader", "vhost": "/prod", "read": "r.*"}}
    requests = [
        {
            "id": "own",
            "user": "reader",
            "vhost": "/prod",
            "action": "read",
            "resource": "r.orders",
        },
        {
            "id": "foreign",
            "user": "reader",
            "vhost": "/prod",
            "action": "read",
            "resource": "q.orders",
        },
    ]

    result = perm_batch(requests, users)

    assert result["own"] is True
    assert result["foreign"] is False