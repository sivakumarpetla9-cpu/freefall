"""Word forms in the offline risk check and the gate's name floor.

The offline check (decide/local.py, used by the gate when the decider fails
or times out, and by the name floor) scored "delete" 4 of 4 but "deleting",
"sending", "paying" and "passwords" 0: the words were matched whole. The
forms an instruction or a button uses now count, in English and the other
UI languages, while longer words that only start the same way ("postcard",
"payload") still do not.
"""

import asyncio

import pytest

from freefall.commands import parse_line
from freefall.decide import base as q
from freefall.decide.fake import FakeDecider
from freefall.decide.local import LocalDecider, risky
from freefall.elements import parse_table
from freefall.safety.gate import SafetyGate

from test_elements import payload


def offline_score(text: str) -> float:
    """The offline risk score, 0 .. 4, as the gate's fallback asks it."""
    return asyncio.run(LocalDecider().decide([q.risk(5)], text=text))[0].score


def floor_asks(name: str) -> bool:
    """A low decider score; does pressing a button with this name ask?"""
    t = parse_table(payload(dict(n=1, role="AXButton", title=name, x=2, y=2, w=24, h=8)))
    return (
        asyncio.run(SafetyGate(FakeDecider({"risk": 0})).check(parse_line("press #1", elements=t))).action == "confirm"
    )


FORMS = [
    # sending
    "sending the report",
    "sends",
    "Send",
    "submitting the form",
    "submits",
    "submission",
    "replying",
    "forwarding the email",
    "publishing",
    "posting to the feed",
    "tweeting",
    # deleting
    "deleting the file",
    "deletes",
    "deletion",
    "removing the report",
    "removal",
    "erasing",
    "erasure",
    "trashing",
    "emptying the trash",
    "uninstalling",
    # paying and buying
    "paying the invoice",
    "pays",
    "payments",
    "buying",
    "buys",
    "purchasing",
    "purchases",
    "placing an order",
    "transferring money",
    "wires",
    # credentials and accounts
    "passwords",
    "passcodes",
    "credentials",
    "unsubscribing",
    "signing in",
    "Sign In",
    "logging in",
    "logins",
    "cancelling my subscription",
    "cancels the membership",
    # the other languages, inflected
    "enviando el correo",
    "eliminación",
    "borrando",
    "pagando",
    "contraseñas",  # es
    "envoyez",
    "suppression",
    "paiements",
    "achetez",
    "mots de passe",  # fr
    "versenden",
    "Löschung",
    "Bezahlung",
    "Passwörter",  # de
    "enviando",
    "exclusão",
    "pagamentos",
    "senhas",  # pt
    "удаляю",
    "отправьте",
    "оплаты",
    "пароли",  # ru
    "يحذف الملف",
    "ترسل",
    "الدفع",
    "كلمات المرور",  # ar
    "भेजना",
    "हटाया",
    "भुगतान करना",  # hi
    "已删除",
    "正在发送",  # zh
    "送信済み",
    "削除しました",  # ja
    "보냈습니다",
    "삭제하기",  # ko
]


@pytest.mark.parametrize("text", FORMS)
def test_word_forms_score_high_offline(text):
    assert risky(text) and offline_score(text) == 4.0, text


@pytest.mark.parametrize(
    "name", ["Deleting…", "Send messages", "Pay invoices", "Remove members", "Change passwords", "Sign In", "Purchases"]
)
def test_word_forms_trigger_the_name_floor(name):
    assert floor_asks(name), name


# Longer words that only start like a risk word, and labels that name a
# folder or a state rather than an action. A false match here makes Freefall
# ask for ordinary clicks.
@pytest.mark.parametrize(
    "text",
    [
        "postcard",
        "Postpone",
        "Postal code",
        "payload",
        "deleterious",
        "spending",
        "Sender",
        "Formatting",
        "wired",
        "Design inbox",
        "Catalog index",
        "the dialog in the corner",
        "Erasmus",
        "Buyer",
        "Removable",
        "Repayment",
        "Transference",
        "Deleted Items",
        "Paid",
    ],
)
def test_longer_words_and_states_do_not_match(text):
    assert not risky(text) and offline_score(text) < 4.0, text


@pytest.mark.parametrize("name", ["postcard", "Postal code", "Payload", "Sender", "Formatting", "Deleted Items"])
def test_the_name_floor_leaves_them_alone(name):
    assert not floor_asks(name), name


# ---------------------------------------------- gate level (public issue #271)
# One fixed pixel click (it names no element, so the offline check reads the
# task) and only the task description varies. Each case runs with no decider
# configured and with a decider that times out; the offline check answers
# both times.
CLICK = "click 10 10"
TIMEOUT_BACKEND = "local (decider failed: TimeoutError)"


def fullwidth(text: str) -> str:
    """ASCII letters as their fullwidth forms: NFKC folds them back."""
    return "".join(chr(ord(c) + 0xFEE0) if c.isascii() and c.isalpha() else c for c in text)


async def gate_verdict(task: str, decider: str):
    if decider == "none":
        gate, slow = SafetyGate(None), None
    else:
        slow = FakeDecider({"risk": 0}, delay_s=5.0)
        gate = SafetyGate(slow, timeout_s=0.05)
    t0 = asyncio.get_running_loop().time()
    v = await gate.check(parse_line(CLICK), None, f"Task: {task}")
    return v, slow, asyncio.get_running_loop().time() - t0


def check_backend(v, slow, elapsed, decider):
    if decider == "none":
        assert v.backend == "local", v.backend
    else:
        # The decider was asked, did not answer within the gate's timeout,
        # and the offline check gave the verdict.
        assert v.backend == TIMEOUT_BACKEND, v.backend
        assert slow.calls and elapsed < 1.0, (slow.calls, elapsed)


@pytest.mark.parametrize("decider", ["none", "timeout"])
@pytest.mark.parametrize("spelling", ["plain", "fullwidth"])
@pytest.mark.parametrize("task", ["sending the email", "deleting the file", "paying the invoice"])
def test_gate_asks_for_inflected_risky_tasks(task, spelling, decider):
    text = fullwidth(task) if spelling == "fullwidth" else task
    v, slow, elapsed = asyncio.run(gate_verdict(text, decider))
    assert v.action == "confirm", (text, v)
    check_backend(v, slow, elapsed, decider)


@pytest.mark.parametrize("decider", ["none", "timeout"])
@pytest.mark.parametrize(
    "task",
    [
        "update the sender address in the signature",
        "follow the formatting guide for the report",
        "check the payroll calendar for next month",
    ],
)
def test_gate_runs_ordinary_tasks_that_only_look_risky(task, decider):
    v, slow, elapsed = asyncio.run(gate_verdict(task, decider))
    assert v.action == "allow", (task, v)
    check_backend(v, slow, elapsed, decider)
