import json
import os
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, TextIOWrapper

import pytest

from freefall.cli import main


def test_replay_selects_latest_app_session_by_modification_time(tmp_path, capsys):
    old = tmp_path / "z-older.jsonl"
    new = tmp_path / "a-newer.jsonl"
    for path, summary, mtime_ns in (
        (old, "old run", 1_700_000_000_000_000_000),
        (new, "new run", 1_700_000_001_000_000_000),
    ):
        path.write_text(
            json.dumps({"type": "run_done", "t": 1.0, "status": "done", "summary": summary}) + "\n", encoding="utf-8"
        )
        os.utime(path, ns=(mtime_ns, mtime_ns))
    assert main(["replay", str(tmp_path)]) == 0
    assert "new run" in capsys.readouterr().out


def test_replay_ignores_directories_with_jsonl_suffix(tmp_path, capsys):
    (tmp_path / "archive.jsonl").mkdir()
    assert main(["replay", str(tmp_path)]) == 1
    assert "no runs" in capsys.readouterr().out


@pytest.mark.parametrize(
    "encoding, expected",
    [
        ("cp1252", "café " + r"\u4f60\u597d \U0001f600"),
        ("utf-8", "café 你好 😀"),
    ],
)
def test_replay_redirected_output(tmp_path, encoding, expected):
    path = tmp_path / "run.jsonl"
    text = "café 你好 😀"
    events = [
        {"type": "turn_done", "text": f'say "{text}"'},
        {"type": "timing", "turn": 1, "index": 1, "command": f'say "{text}"'},
        {"type": "run_done", "t": 1, "status": "done", "summary": text},
    ]
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    buf = BytesIO()
    with TextIOWrapper(buf, encoding=encoding, write_through=True) as out, redirect_stdout(out):
        assert main(["replay", str(path)]) == 0
        assert out.encoding == encoding and out.errors == "strict"
        output = buf.getvalue().decode(encoding)
    assert output.count(f'say "{expected}"') == 2
    assert f"done: {expected}" in output


def test_replay_error_with_unencodable_path(tmp_path):
    path = tmp_path / "你好.jsonl"
    path.write_bytes(b"invalid\n")
    buf = BytesIO()
    with TextIOWrapper(buf, encoding="cp1252", write_through=True) as err, redirect_stderr(err):
        assert main(["replay", str(path)]) == 1
        message = buf.getvalue().decode("cp1252")
    assert r"\u4f60\u597d.jsonl" in message and "line 1" in message
