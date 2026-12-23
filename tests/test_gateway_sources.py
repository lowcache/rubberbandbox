import pytest

from rubberbandbox.gateway import inbound_source
from rubberbandbox.mail import EmlSource, ImapSource, ThunderbirdSource


def test_thunderbird_source_config_wiring(tmp_path):
    mbox = tmp_path / "INBOX"
    mbox.write_bytes(b"")
    source = inbound_source(
        {
            "kind": "thunderbird",
            "name": "tb",
            "path": str(mbox),
            "authserv_id": "mx.example.test",
            "include_body": True,
            "backfill": 7,
        }
    )
    assert isinstance(source, ThunderbirdSource)
    assert source.name == "tb"
    assert source.path == str(mbox)
    assert source.authserv_id == "mx.example.test"
    assert source.include_body is True
    assert source.backfill == 7


def test_imap_source_password_from_env(monkeypatch):
    monkeypatch.setenv("IMAP_PASS", "s3cret")
    source = inbound_source(
        {
            "kind": "imap",
            "name": "mailbox",
            "host": "imap.example.test",
            "port": 1993,
            "user": "alice",
            "password_env": "IMAP_PASS",
            "mailbox": "INBOX",
            "authserv_id": "mx.example.test",
            "include_body": True,
            "backfill": 3,
        }
    )
    assert isinstance(source, ImapSource)
    assert source.name == "mailbox"
    assert source.host == "imap.example.test"
    assert source.port == 1993
    assert source.user == "alice"
    assert source.password == "s3cret"
    assert source.mailbox == "INBOX"
    assert source.authserv_id == "mx.example.test"
    assert source.include_body is True
    assert source.backfill == 3


def test_imap_source_password_from_file(tmp_path):
    secret = tmp_path / "pw.txt"
    secret.write_text("file-secret\n")
    source = inbound_source(
        {
            "kind": "imap",
            "name": "mailbox",
            "host": "imap.example.test",
            "user": "alice",
            "password_file": str(secret),
            "authserv_id": "mx.example.test",
        }
    )
    assert isinstance(source, ImapSource)
    assert source.password == "file-secret"


@pytest.mark.parametrize(
    "spec, message",
    [
        (
            {"kind": "imap", "name": "mailbox", "host": "h", "user": "u", "authserv_id": "mx"},
            "provide exactly one of password_env or password_file",
        ),
        (
            {
                "kind": "imap",
                "name": "mailbox",
                "host": "h",
                "user": "u",
                "authserv_id": "mx",
                "password_env": "A",
                "password_file": "B",
            },
            "provide exactly one of password_env or password_file",
        ),
    ],
)
def test_imap_requires_exactly_one_password_ref(spec, message):
    with pytest.raises(SystemExit, match=message):
        inbound_source(spec)


def test_imap_missing_password_env_raises_clear_error(monkeypatch):
    monkeypatch.delenv("MISSING_IMAP_PASS", raising=False)
    with pytest.raises(SystemExit, match="cannot resolve secret password"):
        inbound_source(
            {
                "kind": "imap",
                "name": "mailbox",
                "host": "h",
                "user": "u",
                "password_env": "MISSING_IMAP_PASS",
                "authserv_id": "mx.example.test",
            }
        )


def test_imap_missing_authserv_id_raises_clear_error(monkeypatch):
    monkeypatch.setenv("IMAP_PASS", "x")
    with pytest.raises(SystemExit, match="inbound source needs authserv_id"):
        inbound_source(
            {
                "kind": "imap",
                "name": "mailbox",
                "host": "h",
                "user": "u",
                "password_env": "IMAP_PASS",
            }
        )


def test_thunderbird_missing_authserv_id_raises_clear_error(tmp_path):
    mbox = tmp_path / "INBOX"
    mbox.write_bytes(b"")
    with pytest.raises(SystemExit, match="inbound source needs authserv_id"):
        inbound_source({"kind": "thunderbird", "name": "tb", "path": str(mbox)})


def test_eml_requires_authserv_id(tmp_path):
    maildir = tmp_path / "mail"
    maildir.mkdir()
    with pytest.raises(SystemExit, match="inbound source needs authserv_id"):
        inbound_source({"kind": "eml", "name": "mail", "path": str(maildir)})
