"""Safety gate: allow / confirm / deny every command before it runs.

Order of checks:
1. Hard deny rules (dangerous shell text, typing into a terminal like `sudo`).
2. Always-confirm rules (key combos that delete files, send shortcuts,
   typed text with a line break: it presses Return mid-text, which can send
   a message).
3. Decider `risk` score for mutating commands, with a timeout; the offline
   heuristic answers if the decider is slow or fails. The question asks only
   about irreversible, high-risk actions: sending a message or email,
   deleting, purchases and payments, entering credentials. Everything else
   (holds, drags, pastes, quitting an app, ordinary clicks and typing) runs
   without a prompt.
4. Floor: a target element whose own name is a risky word (button "Delete
   selected", "Send", "Submit", "Pay") asks even on a low score, since the
   decider's score for the same press varies from call to call. The brain
   passes what the action lands on (`targets`): the table element under a
   pixel click, a drop or the pointer for hold/release mouse, and the
   focused element for Space and Return. A button in a dialog whose text is
   risky asks too, unless it backs out (Cancel). Without a table only the
   score and the client-reported focus apply.
A low risk score never overrides rules 1-2 or the floor.

Fast path (`fast_path=True`, the default): a first tier that answers in
only for what cannot send, delete, pay or sign in. It applies after rules 1-2
and only to element commands on an ordinary named text field (text field or
search field) of the accessibility table:
- `press #N` on it, which only moves focus;
- `type #N "..."` of one plain line into it.
Pixel clicks and pixel typing never take it. Never with a key or mouse
button held (chords), never for text with a line break, control or format
character, never for text areas (documents, terminals, editors), combo
boxes, password fields, unnamed elements, elements in a dialog, or a name,
label, placeholder, help or id that `fast_name_ok` does not clear (a risk
word, a credential, payment, identity or recovery stem in any language of
the lists, digits, or a script it does not cover). The name floor must be
empty too. Everything else takes the normal path.

`confirmations=False` (the user turned confirmations off) turns every
`confirm` into `allow`; deny rules still apply.

`platform` is the client's OS (session.create; None: the brain's own OS).
On Windows and Linux, Shift+Delete confirms and ctrl navigation combos skip
the risk check; the Windows shell deny rules apply to a Windows client.

In dry-run nothing is injected, so `confirm` verdicts are reported as
"would ask" and the run continues. In live mode the user is asked in the
terminal and a missing answer counts as "no".
"""

from __future__ import annotations

import asyncio
import math
import re
import time
import unicodedata
from dataclasses import dataclass
from typing import Awaitable, Callable, Iterable, Sequence

from ..commands import (
    Command,
    command_element,
    describe_command,
    element_describe,
    element_dialog,
    element_name,
    element_names,
    quote,
)
from ..decide import base as q
from ..decide.base import Answer, Decider
from ..decide.local import BACKS_OUT, LocalDecider, normalize, readings, risky
from ..platforms import resolve_platform
from ..types import Frame

# Running a script straight from the network, however it is spelled:
# - piped into a shell later on the same line (`curl x | sh`, `| /bin/bash`,
#   `| tee f | sh`), also behind a wrapper (`| env -i sh`, `| xargs sh`,
#   `| nohup bash`, `| (sh)`, `| $SHELL`) or through output process
#   substitution (`curl x > >(sh)`, `curl -o >(bash) x`);
# - handed to a shell, eval or source through $(...), `...`, <(...) or zsh's
#   =(...), wherever the fetch sits inside it (`sh -c "$(curl x)"`,
#   `sh -c "$(echo; curl x)"`, `bash <(exec curl x)`, `zsh =(curl x)`).
# The shell name ends at a word boundary, so checking a download
# (`curl x | shasum`) is not denied. The pipe scan stops at a line break, so
# prose or a Markdown table that mentions curl and bash on different lines is
# not denied (a trailing `\` continues the line: normalize_for_deny joins it),
# and an empty pipe segment (`| curl | 8.4 | | bash |`, a one-line table) is
# not a pipe into bash.
# Cost: the pipe scan stops at the next curl/wget (whose own match covers the
# rest), and the substitution scan stops at the next shell word and skips
# whole $(...) groups, so text is not rescanned from many starts. The slowest
# input found (`sh$(` repeated, every group left open) takes about 9 ms at
# the 2,000-character `type` cap.
_SHELL = r"(?:(?:ba|z|da|k|a|c|tc|mk|ya)?sh|fish)\b"
_FETCH = r"\b(?:curl|wget)\b"
# Programs that run the command after them: `| env -i sh`, `| xargs -0 sh -c`.
_WRAP = (
    r"(?:env|command|exec|nohup|xargs|busybox|nice|setsid|time|stdbuf|timeout|sudo|doas|"
    r"caffeinate|unbuffer)"
)
_PIPE = r"(?<!\|)(?<!\|\s)\|(?!\|)&?"
_TARGET = (
    rf"[({{]?\s*(?:(?:[\w./-]*/)?{_WRAP}\b[^|;&()\r\n]*?\s)?"
    rf"(?:(?:[\w./-]*/)?{_SHELL}|\$\{{?SHELL\b)"
)
_OPEN = r"(?:\$\(|<\(|(?<![\w\]])=\(|`)"
_STARTER = rf"(?:\b{_SHELL}|\beval\b|\bsource\b|(?:^|(?<=[\s;&|(]))\.(?=\s))"
# Between the shell word and the substitution: no ; & | or line break outside
# a $(...) group, and no second shell word (its own match starts there).
_BETWEEN = (
    rf"(?:(?!{_OPEN}|{_STARTER})[^;&|\r\n]"
    r"|(?:\$\(|<\(|(?<![\w\]])=\()[^)]*+\)|`[^`]*+`)*?"
)
_REMOTE_SCRIPT = (
    rf"{_FETCH}(?:(?!{_FETCH})[^\r\n])*?(?:{_PIPE}|>\()\s*{_TARGET}"
    rf"|{_STARTER}{_BETWEEN}{_OPEN}[^)`]*?{_FETCH}"
)
DENY_TEXT = re.compile(
    r"(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|\bsudo\b|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|"
    rf"{_REMOTE_SCRIPT}|\bdiskutil\s+erase|csrutil\s+disable)",
    re.I | re.M,
)
# Match command positions (including shell wrappers and pipelines) instead
# of blocking ordinary prose such as "please format the report".
WINDOWS_DENY_TEXT = re.compile(
    r"""(?:^|[;&|({'\r\n"]|\b(?:cmd|powershell|pwsh)(?:\.exe)?\s+(?:[/-]\w+\s+)*)\s*
        @?(?:(?:[a-z]:)?[\\/\w.-]*[\\/])?
        (?:
            (?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher\s+/w|
               remove-item|ri|rm|clear-disk|initialize-disk|format-volume|remove-partition|
               remove-volume|stop-computer|restart-computer|stop-process|invoke-expression|iex)
               (?:\.exe)?(?=[\s/;"']|$)
          | format(?:\.com|\.exe)?\s+(?:[a-z]:|/)
          | sc(?:\.exe)?\s+delete\b
          | reg(?:\.exe)?\s+(?:delete|import|restore)\b
          | vssadmin(?:\.exe)?\s+delete\b
          | (?:certutil(?:\.exe)?\s+-(?:urlcache|decode)|bitsadmin(?:\.exe)?\s+/transfer|mshta(?:\.exe)?\b|wevtutil(?:\.exe)?\s+cl\b)
          | (?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*-e(?:nc(?:odedcommand)?)?\s
        )""",
    re.I | re.X,
)


def normalize_for_windows_deny(text: str) -> str:
    """Undo cmd ^ and PowerShell ` obfuscation while keeping path backslashes."""
    out = re.sub(r"\^\r?\n", " ", text)
    out = out.replace("^", "")
    out = re.sub(r"`\r?\n", " ", out)
    return re.sub(r"`([A-Za-z0-9_.-])", r"\1", out)
# Windows: Shift+Delete deletes files without the Recycle Bin. Like the macOS
# list below, only deleting asks; locking, Run and closing an app do not.
WINDOWS_CONFIRM_COMBOS = [{"shift", "forwarddelete"}]


def normalize_for_deny(text: str) -> str:
    """Undo shell obfuscation for the deny check only; the typed text is unchanged."""
    out = re.sub(r"\$\{IFS\}|\$IFS", " ", text)
    # A backslash before a line break continues the command on the next line.
    out = re.sub(r"\\\r?\n", " ", out)
    # Quotes inside or around a bare word vanish in the shell: ba''sh,
    # b"a"sh, 'sh' and $'curl' run bash, sh and curl.
    out = re.sub(r"\$'([\w./-]*)'", r"\1", out)
    out = re.sub(r"""(['"])([\w./-]*)\1""", r"\2", out)
    # The shell drops a backslash before a letter or digit: s\udo runs sudo.
    return re.sub(r"\\(?=[A-Za-z0-9])", "", out)


# Move to Trash, Empty Trash, delete immediately: deleting files.
CONFIRM_COMBOS = [
    {"cmd", "delete"},
    {"cmd", "shift", "delete"},
    {"cmd", "option", "delete"},
]
# Send shortcuts: Cmd+Return sends in Mail replies, Messages, Slack, Gmail and
# Outlook; Cmd+Shift+D is Mail's Send. Windows and Linux: Ctrl+Enter (Outlook,
# Gmail, Teams) and Alt+S (Outlook).
SEND_COMBOS = [{"cmd", "return"}, {"cmd", "shift", "d"}]
WINDOWS_SEND_COMBOS = [{"control", "return"}, {"option", "s"}]
# Keys that act on whatever has keyboard focus: Space and Return press a
# focused button. They are risk-checked, and the name floor reads the focused
# element (the table element of the last `focus #N` / `type #N`, and the
# client's `ax_focus` report).
FOCUS_KEYS = {"return", "space"}
SAFE_KEYS = {"up", "down", "left", "right", "tab", "escape", "pageup", "pagedown", "home", "end"}


def is_focus_key(cmd: Command) -> bool:
    """`press` or `hold` of Space or Return: it presses whatever has focus."""
    if cmd.verb == "press":
        return bool(set(cmd.args["keys"]) & FOCUS_KEYS)
    return cmd.verb == "hold" and cmd.args.get("key") in FOCUS_KEYS


# Characters that type as Return: line feed and carriage return, Enter
# (U+0003), the other line breaks Python splits lines on (vertical tab, form
# feed, file/group/record separators, next line) and the Unicode line and
# paragraph separators.
LINE_BREAKS = frozenset("\n\r\x03\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
MODIFIER_KEYS = {"cmd", "control", "option", "shift", "fn"}
CHORD_MODIFIERS = {"cmd", "control", "option"}


def has_line_break(text: str) -> bool:
    return any(ch in LINE_BREAKS for ch in text)


def presses_focus(cmd: Command) -> bool:
    """Space or Return reaching whatever has focus: `press`/`hold` of the
    key, or typed text with a space or a line break in it."""
    if is_focus_key(cmd):
        return True
    return cmd.verb in TEXT_VERBS and (" " in cmd.args["text"] or has_line_break(cmd.args["text"]))


def leaves_field_at(text: str) -> int:
    """Where typed text can first move focus out of the field, or -1: Tab,
    backtab (U+0019), Escape and every other control character but a line
    break (a line break presses the focused element; it is checked apart)."""
    for i, ch in enumerate(text):
        if ch not in LINE_BREAKS and unicodedata.category(ch) == "Cc":
            return i
    return -1


def _tab_then_press(text: str) -> bool:
    i = leaves_field_at(text)
    return i >= 0 and (" " in text[i:] or has_line_break(text[i:]))


def _unside(k: str) -> str:
    """rightcmd -> cmd (a right-hand modifier counts as the modifier)."""
    return k.removeprefix("right") if k.startswith("right") and k != "right" else k


def typed_key(ch: str) -> str:
    """The key a typed character goes down as, for chords under held keys."""
    if ch in LINE_BREAKS:
        return "return"
    return {" ": "space", "\t": "tab"}.get(ch, ch.lower())


# Navigation / clipboard / view combos that cannot send, delete or buy anything.
SAFE_COMBOS = [
    {"cmd", "l"},
    {"cmd", "t"},
    {"cmd", "f"},
    {"cmd", "c"},
    {"cmd", "a"},
    {"cmd", "z"},
    {"cmd", "space"},
    {"cmd", "tab"},
    {"cmd", "shift", "t"},
    {"cmd", "r"},
    {"cmd", "["},
    {"cmd", "]"},
    {"cmd", "="},
    {"cmd", "+"},
    {"cmd", "-"},
    {"shift", "tab"},
    {"cmd", "shift", "tab"},
    {"control", "tab"},
    {"control", "shift", "tab"},
]
# Windows and Linux use these (the session's platform; ctrl is "control",
# alt "option", the Windows or Super key "cmd" after normalize_key).
WINDOWS_SAFE_COMBOS = [{"control", key} for key in ("l", "t", "f", "c", "a", "z", "r", "tab", "=", "+", "-")] + [
    {"shift", "tab"},
    {"option", "tab"},
    {"control", "shift", "tab"},
    {"control", "shift", "t"},
]
CHECK_VERBS = {"click", "double", "copy", "drag", "type", "press", "el_press", "el_type", "open"}
# Element commands are gated like the pixel commands they replace: `press #N`
# like a click (always risk-checked, with the element's role and name in the
# question), `type #N "..."` like type (deny rules too). `focus #N` only moves
# keyboard focus inside the target app, like a move: no risk check.
TEXT_VERBS = {"type", "el_type"}

# Fast path (first tier). Pressing an ordinary text field by its element id
# only moves focus, and one line typed into it by id cannot send, delete or
# pay: Return, a send shortcut or a button press does that, and those are
# checked on their own. Element commands only: the client re-reads the
# element before acting, while a pixel click can land on an unnamed button
# inside a field, a truncated table can mislead the hit test, and a page can
# fake a text role. AXTextArea is left out (documents, terminals, code
# editors), and so is AXComboBox (a select-style combo box picks an option,
# such as Delete, from one typed letter).
FAST_INPUT_ROLES = {"AXTextField", "AXSearchField"}
FAST_VERBS = {"el_press", "el_type"}
# A fast line goes to the client with `ax_only`: if the field refuses AX
# focus, the client refuses the line with this error instead of clicking or
# typing at the element's centre, and the brain checks it the normal way.
AX_FOCUS_FAILED = "ax_focus_failed"
# Names of fields that take credentials, payment, identity or recovery
# details. Matched as substrings of every `readings()` copy of every name
# (normalized, casefolded, marks stripped, lookalike letters as Latin), so a
# compound like Kartennummer or Bestätigungscode matches its stem. Broad on
# purpose: a false match only costs one decider call.
_SENSITIVE_LATIN = (
    # password, user name, sign-in, email, account
    "pass|pwd|kennw|wachtw|hasł|hasl|contrase|senha|mot de passe|mdp|parola|"
    "user|benutzer|utilisateur|usuari|utilizador|utente|gebruiker|użytkown|uzytkown|nutzer|"
    "login|log in|logon|sign in|signin|anmeld|einlogg|identifiant|connexion|inloggen|accedi|"
    "mail|courriel|correo|account|konto|compte|cuenta|conta|conto|rekening|"
    # card, card security code, bank
    "card|karte|karten|carte|tarjeta|cartão|cartao|carta|kaart|karta|karty|"
    "cvv|cvc|csc|cvn|cid|cryptogramme|prüfziffer|pruefziffer|iban|swift|routing|sort code|bank|"
    # codes: OTP, verification, security
    "code|codice|código|codigo|kod|otp|one-time|one time|einmal|"
    "verif|bestätig|bestatig|vérif|weryfik|controll|"
    "secur|sécur|segur|sicher|sicur|beveilig|bezpiecz|"
    "token|secret|geheim|segredo|secreto|private|privat|privé|privad|"
    # crypto wallet recovery
    "seed|recover|recuper|récupér|wiederherst|herstel|odzysk|ripristin|phrase|mnemonic|wallet|"
    # card expiry and holder
    "expir|ablauf|gültig|gultig|verval|vencim|caducid|validade|scadenz|ważno|wazno|"
    "valid thru|valid until|mm/yy|mm / yy|mm/aa|mm/jj|"
    "holder|inhaber|titulaire|titular|titolare|kaarthouder|posiadacz|"
    # digit and OTP-style boxes
    "digit|ziffer|chiffre|dígito|digito|cifra|cijfer|cyfr|"
    # phone, address, identity, numbers
    "phone|telefon|téléphone|teléfono|telefone|telefoon|mobil|handy|cell|"
    "address|adress|adresse|direcci|endereç|endereco|indirizz|adres|"
    "birth|geburt|naissance|nacimiento|nascimento|urodz|"
    "passport|passeport|pasaporte|reisepass|paszport|"
    "social security|ssn|steuer|fiscal|tax|nif|cpf|dni|pesel|"
    "number|nummer|numéro|número|numero|numer|"
    # payment
    "credit|crédit|crédito|kredit|debit|débit|billing|payment|zahlung|paiement|pago|pagamento|pagament|płatn|platn|"
    "auth|2fa|mfa|two-factor|two factor|"
    # more Latin-script languages: password (es clave, tr şifre, id sandi,
    # sv lösenord, fi salasana, cs/sk heslo, hu jelszó, vi mật khẩu), card
    # (tr kart, id kartu, vi thẻ), German bank code (BLZ), security
    # questions (maiden name, answer, respuesta, Antwort, réponse)
    "clave|sifre|şifre|sandi|losenord|lösenord|salasana|heslo|jelsz|mat khau|mật khẩu|"
    "kart|kartu|thẻ|blz|maiden|answer|respuesta|antwort|reponse|réponse"
)
_SENSITIVE_OTHER = (
    # ru
    "карт|код|пароль|парол|пин|пошт|пользоват|логин|учетн|учётн|почт|счет|счёт|банк|телефон|адрес|номер|"
    "подтвержд|провер|безопасн|срок|действ|держател|владел|восстанов|фраз|секрет|ключ|оплат|платеж|платёж|"
    # ar
    "بطاق|رمز|كود|كلمة المرور|كلمة السر|مستخدم|حساب|بريد|هاتف|جوال|عنوان|رقم|تحقق|أمان|امان|انتهاء|"
    "صلاحية|حامل|سري|استرداد|استعادة|عبارة|مفتاح|دفع|"
    # hi
    "कार्ड|कोड|पासवर्ड|उपयोगकर्ता|यूज़र|यूजर|पिन|खाता|ईमेल|फ़ोन|फोन|मोबाइल|पता|नंबर|संख्या|सत्यापन|"
    "सुरक्षा|समाप्ति|धारक|ओटीपी|पुनर्प्राप्ति|वाक्यांश|"
    # zh (simplified, traditional)
    "卡|码|碼|密|用户|用戶|帐|账|帳|户|戶|邮|郵|电话|電話|手机|手機|地址|号|號|验证|驗證|安全|"
    "有效期|持卡|助记|助記|恢复|恢復|私钥|私鑰|支付|"
    # ja
    "カード|コード|パスワード|ユーザ|暗証|口座|メール|携帯|住所|番号|認証|確認|セキュリティ|有効期限|"
    "名義|秘密|復元|リカバリ|シード|フレーズ|"
    # ko
    "카드|코드|비밀번호|암호|사용자|아이디|계좌|이메일|메일|전화|휴대|주소|번호|인증|확인|보안|유효|만료|"
    "소유자|명의|복구|시드|문구|비밀"
)
SENSITIVE_FIELD = re.compile(rf"{_SENSITIVE_LATIN}|{_SENSITIVE_OTHER}|\b(pin|key|keys|id|ids|dob|otp)\b")
# Scripts of the languages the word lists cover. A name in any other script
# (Greek, Thai, Hebrew ...) is not understood, so it takes the normal path.
_KNOWN_SCRIPTS = ("LATIN", "CYRILLIC", "ARABIC", "DEVANAGARI", "CJK", "HIRAGANA", "KATAKANA", "HANGUL")


def fast_name_ok(text: str) -> bool:
    """True only for a field name the fast path understands and that names
    nothing sensitive. Fails closed: digits (OTP boxes such as "Digit 1"),
    fewer than two letters, letters from a script the lists do not cover,
    Latin mixed with Cyrillic or Greek (Сard with a Cyrillic С), a risk word
    or a sensitive stem in any reading."""
    n = normalize(text)
    letters = [ch for ch in n if ch.isalpha()]
    if len(letters) < 2 or any(unicodedata.category(ch) == "Nd" for ch in n):
        return False
    scripts = set()
    for ch in letters:
        name = unicodedata.name(ch, "")
        script = next((s for s in _KNOWN_SCRIPTS if name.startswith(s)), None)
        if script is None:
            return False
        scripts.add(script)
    if "LATIN" in scripts and "CYRILLIC" in scripts:
        return False
    if risky(text):
        return False
    return not any(SENSITIVE_FIELD.search(r) for r in readings(text))


def plain_line(text: str) -> bool:
    """One line of plain text: no line break, no control character (Tab,
    Escape, backtab ...) and no format character (zero-width, bidi)."""
    return not has_line_break(text) and not any(unicodedata.category(ch) in ("Cc", "Cf") for ch in text)


@dataclass
class Verdict:
    action: str  # allow | confirm | deny
    reason: str = ""
    risk: float | None = None  # normalized 0..1
    decision_ms: float | None = None
    backend: str = ""
    fast: bool = False  # allowed by the fast path, without a decider call


def normalized_score(a: Answer, levels: int) -> float | None:
    """The answer's score on 0..1, or None when it is unusable: missing, a
    boolean, a string (even "2"), not a number, not finite (NaN, infinity)
    or outside 0..levels-1. Never clamped: a decider that answers -1 or 7 is
    broken, and the gate asks rather than reading it as "no risk" or "full
    risk"."""
    if a.score is None or isinstance(a.score, (bool, str, bytes)):
        return None
    try:
        s = float(a.score)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(s):
        return None
    top = levels - 1 if levels > 1 else 1
    if not 0.0 <= s <= top:
        return None
    return s / top


def risk_answer(answers, name: str) -> Answer | None:
    """The answer to the question named `name`, or None. A decider may answer
    in another order or answer something else; only the risk answer counts."""
    for a in answers or ():
        if getattr(a, "name", None) == name:
            return a
    return None


class SafetyGate:
    def __init__(
        self,
        decider: Decider | None = None,
        *,
        threshold: float = 0.6,
        timeout_s: float = 2.5,
        mode: str = "mutating",
        levels: int = 5,
        confirm: Callable[[Command, Verdict], Awaitable[bool]] | None = None,
        live: bool = False,
        confirmations: bool = True,
        platform: str | None = None,
        fast_path: bool = True,
    ):
        self.fast_path = fast_path
        # The client's OS (session.create); None: the brain's own OS.
        self.platform = resolve_platform(platform)
        self.decider = decider
        self.fallback = LocalDecider()
        if mode not in ("mutating", "off"):
            raise ValueError(f"invalid safety gate mode: {mode!r}")
        self.threshold = threshold
        self.timeout_s = timeout_s
        # Live safety gates must never run with risk checking turned off.
        self.mode = "mutating" if live and mode == "off" else mode
        self.levels = levels
        self.confirm = confirm
        self.live = live
        self.confirmations = confirmations
        self.held: set[str] = set()
        pc = self.platform != "macos"
        self.confirm_combos = CONFIRM_COMBOS + WINDOWS_CONFIRM_COMBOS if pc else CONFIRM_COMBOS
        self.send_combos = WINDOWS_SEND_COMBOS if pc else SEND_COMBOS
        self.safe_combos = WINDOWS_SAFE_COMBOS if pc else SAFE_COMBOS

    def keys_down(self, cmd: Command, held: Iterable[str] = ()) -> set[str]:
        """The keys a press or key hold puts down together, with the keys
        already held (`hold cmd` then `press return` is Cmd+Return)."""
        if cmd.verb == "press":
            keys = set(cmd.args["keys"])
        elif cmd.verb == "hold" and cmd.args.get("key") != "mouse":
            keys = {cmd.args["key"]}
        else:
            return set()
        keys |= self.held_keys(held)
        return {_unside(k) for k in keys}

    def held_keys(self, held: Iterable[str] = ()) -> set[str]:
        """Keys held down: by earlier planned lines and by lines that ran."""
        return {_unside(k) for k in set(held) | self.held} - {"mouse"}

    def mouse_held(self, held: Iterable[str] = ()) -> bool:
        return "mouse" in set(held) | self.held

    def _combo(self, keys: set[str]) -> Verdict | None:
        combo = "+".join(sorted(keys))
        if any(c <= keys for c in self.confirm_combos):
            return Verdict("confirm", f"deletes: {combo}")
        if any(c <= keys for c in self.send_combos):
            return Verdict("confirm", f"sends: {combo}")
        return None

    def rule_check(self, cmd: Command, held: Iterable[str] = ()) -> Verdict | None:
        if cmd.verb in TEXT_VERBS:
            text = cmd.args["text"]
            # The Windows check reads the raw text: normalize_for_deny drops
            # backslashes, which are path separators on Windows.
            if DENY_TEXT.search(normalize_for_deny(text)) or (
                self.platform == "windows"
                and (WINDOWS_DENY_TEXT.search(text) or WINDOWS_DENY_TEXT.search(normalize_for_windows_deny(text)))
            ):
                return Verdict("deny", "dangerous shell text")
            if has_line_break(text):
                # Typing this presses Return mid-text in whatever app has focus.
                return Verdict("confirm", "multiline text presses Return")
            mods = self.held_keys(held) & CHORD_MODIFIERS
            if mods:
                # Under a held Cmd, Control or Option each typed character is
                # a chord: `hold cmd`, `hold shift`, `type "d"` is Cmd+Shift+D.
                for ch in text:
                    v = self._combo(self.held_keys(held) | {typed_key(ch)})
                    if v is not None:
                        return v
        keys = self.keys_down(cmd, held)
        if keys and (cmd.verb == "press" or not cmd.args.get("modifier") or keys - MODIFIER_KEYS):
            # A combo fires once a non-modifier key is down with it: holding
            # cmd alone does nothing yet, but cmd joining a held delete
            # repeats as Cmd+Delete.
            return self._combo(keys)
        return None

    def needs_risk_check(self, cmd: Command, held: Iterable[str] = ()) -> bool:
        if self.mode != "off" and cmd.verb in ("hold", "release") and cmd.args.get("key") == "mouse":
            # A button press, same risk as a click; the release is where a
            # button fires (hold on one spot, move, release on Delete).
            return True
        if self.mode != "off" and cmd.verb == "release" and cmd.args.get("key") == "all" and self.mouse_held(held):
            return True  # `release all` lets go of the held mouse button too
        if self.mode != "off" and is_focus_key(cmd):
            return True  # `hold return` presses the focused button like `press return`
        if self.mode != "off" and cmd.verb == "hold" and cmd.args.get("key") != "mouse":
            # A held key goes down like a press (public #332); a modifier or a
            # navigation key alone does nothing.
            return not cmd.args.get("modifier") and cmd.args.get("key") not in SAFE_KEYS
        if self.mode == "off" or cmd.verb not in CHECK_VERBS:
            return False
        if cmd.verb == "press":
            keys = set(cmd.args["keys"])
            return not (keys <= SAFE_KEYS or keys in self.safe_combos)
        return True

    @staticmethod
    def _elements(cmd: Command, targets: Sequence[dict]) -> list[dict]:
        el = command_element(cmd)
        return [el] if el else list(targets)

    @staticmethod
    def _describe(cmd: Command, under: str, targets: Sequence[dict]) -> str:
        """The target for the risk question: `button "OK" in dialog "Delete
        Report 12? This cannot be undone."`."""
        els = SafetyGate._elements(cmd, targets)
        if not els:
            return under
        el = els[0]
        dialog = element_dialog(el)
        return element_describe(el) + (f" in dialog {quote(dialog[:200])}" if dialog else "")

    @staticmethod
    def floor(cmd: Command, under: str = "", targets: Sequence[dict] = ()) -> str:
        """Why the action asks whatever the score, or "". A target whose own
        names are a risky word (button "Delete selected", an icon button with
        help "Move to Trash", a Submit button); or a button in a dialog whose
        title or text is risky (OK under "Delete Report 12?"), unless the
        button backs out (Cancel, No)."""
        if under and risky(under):
            return f"target is {under}"
        for el in SafetyGate._elements(cmd, targets):
            names = element_names(el)
            if any(risky(n) for n in names):
                return f"target is {element_describe(el)}"
            dialog = element_dialog(el)
            if dialog and risky(dialog) and not BACKS_OUT.match(element_name(el)):
                return f"target is {element_describe(el)} in dialog {quote(dialog[:80])}"
        return ""

    @staticmethod
    def fast_field(el: object) -> bool:
        """An ordinary named text field the fast path may act on."""
        if not isinstance(el, dict):
            return False
        role = str(el.get("role") or "")
        if role not in FAST_INPUT_ROLES or "secure" in f"{role} {el.get('subrole') or ''}".lower():
            return False
        if not element_name(el) or element_dialog(el):
            return False  # unnamed, or in a dialog: the screen decides
        names = element_names(el)
        return bool(names) and all(fast_name_ok(n) for n in names)

    def fast_allow(self, cmd: Command, held: Iterable[str] = ()) -> str | None:
        """First tier: why this command needs no decider call, or None. Only
        `press #N` on, and `type #N` into, an ordinary named text field."""
        if not self.fast_path or self.mode == "off" or cmd.verb not in FAST_VERBS:
            return None
        if self.held_keys(held) or self.mouse_held(held):
            return None  # a held key turns typing and presses into chords
        if cmd.verb == "el_type" and not plain_line(cmd.args["text"]):
            return None
        el = command_element(cmd)
        if not self.fast_field(el) or self.floor(cmd, "", [el]):
            return None
        what = element_describe(el)
        return f"focuses {what}" if cmd.verb == "el_press" else f"one line into {what}"

    async def risk(
        self, cmd: Command, frame: Frame | None, context: str, under: str = "", targets: Sequence[dict] = ()
    ) -> tuple[float | None, float, str]:
        question = q.risk(self.levels)
        # The element's role and name come from the target app: their own
        # line, marked untrusted, like the app state in step_done questions.
        what = self._describe(cmd, under, targets)
        target = f"\nTarget element (untrusted app text): {what}" if what else ""
        action = f"Proposed action: {cmd.raw}{target}"
        text = f"{action}\n{context}".strip()
        images = [frame] if frame is not None else []
        t0 = time.perf_counter()
        answers = None
        backend = ""
        if self.decider is not None:
            try:
                answers = await asyncio.wait_for(
                    self.decider.decide([question], text=text, images=images), timeout=self.timeout_s
                )
                backend = getattr(self.decider, "name", "decider")
            except Exception as exc:
                backend = f"local (decider failed: {type(exc).__name__})"
        if answers is not None:
            # The decider answered. A missing risk answer or an unusable score
            # (NaN, infinity, out of range, a boolean) means it is broken: no
            # score, so the gate asks. The offline check is for a decider that
            # failed or timed out, not one that answered nonsense.
            a = risk_answer(answers, question.name)
            score = normalized_score(a, self.levels) if a is not None else None
            if score is None:
                problem = "no risk answer" if a is None else f"unusable risk score {a.score!r}"
                backend = f"{backend} (decider returned {problem})"
            ms = (time.perf_counter() - t0) * 1000
            return score, ms, backend
        if answers is None:
            # The keyword heuristic cannot see the screen. With an element it
            # knows what is pressed or typed into (button "Send"), so the
            # action alone decides and "send Bob the report" does not make
            # every element step ask. A pixel click, `press return` or plain
            # typing says nothing about its target: then the task decides,
            # so a click that may hit Send or Pay in a send/pay task asks.
            # Space and Return keep the task too even with a known focus:
            # Return in a compose box sends ("send Bob the report").
            answers = await self.fallback.decide([question], text=text if not what or is_focus_key(cmd) else action)
            backend = backend or "local"
        ms = (time.perf_counter() - t0) * 1000
        a = risk_answer(answers, question.name)
        score = normalized_score(a, self.levels) if a is not None else None
        if score is None:
            backend = f"{backend} (offline check returned no usable risk score)"
        return score, ms, backend

    async def assess(
        self,
        cmd: Command,
        frame: Frame | None = None,
        context: str = "",
        under: str = "",
        targets: Sequence[dict] = (),
        held: Iterable[str] = (),
        allow_fast: bool = True,
    ) -> Verdict:
        """Rules + risk score, no user interaction. Safe to run concurrently for
        several streamed commands so risk latency overlaps model writing.
        `allow_fast=False`: skip the fast path (a fast line whose AX focus
        failed is checked again the normal way).

        `targets`: the table elements the action lands on as the brain sees
        them (under a pixel click or the pointer, or with keyboard focus for
        Space and Return); element commands carry their own. `under`: the
        same as plain text (`button "Delete selected"`). `held`: keys earlier
        planned lines hold down. Space or Return with no named focus asks:
        the gate cannot tell a search field from a Send button."""
        v = self.rule_check(cmd, held)
        if v is not None and v.action == "deny":
            return v
        if v is None and self.needs_risk_check(cmd, held):
            why = self.fast_allow(cmd, held) if allow_fast else None
            if why is not None:
                return Verdict("allow", f"fast path: {why}", None, 0.0, "fast path", fast=True)
            score, ms, backend = await self.risk(cmd, frame, context, under, targets)
            floor = self.floor(cmd, under, targets)
            if not floor and presses_focus(cmd) and not command_element(cmd) and not targets and not under:
                floor = "the focused element is unknown"
            if not floor and cmd.verb in TEXT_VERBS and _tab_then_press(cmd.args["text"]):
                # Tab moves focus mid-text; the space or line break after it
                # presses whatever took focus.
                floor = "the focused element is unknown"
            if score is None:
                # No usable score (a broken decider, see risk()): ask rather
                # than read nothing as "no risk".
                v = Verdict("confirm", f"no usable risk score: {backend}", None, ms, backend)
            elif score >= self.threshold:
                v = Verdict("confirm", f"risk {score:.2f} >= {self.threshold}", score, ms, backend)
            elif floor:
                # Floor: the decider's score varies from call to call. Live, the
                # same press on button "Delete selected" scored 0.93, 0.70 and
                # 0.36, and at 0.36 a report was deleted without asking. A
                # target whose own name says send, submit, delete, pay or
                # credentials always asks, whatever the score.
                v = Verdict("confirm", floor, score, ms, backend)
            else:
                v = Verdict("allow", "", score, ms, backend)
        return v or Verdict("allow")

    async def check(self, cmd: Command, frame: Frame | None = None, context: str = "") -> Verdict:
        return await self.finalize(cmd, await self.assess(cmd, frame, context))

    def ordered_verdict(self, cmd: Command, v: Verdict) -> Verdict:
        # Assessments run concurrently; this runs in command order. A line
        # assessed before earlier holds ran is checked again against the keys
        # held now, so `hold cmd` then `press delete` asks like `press
        # cmd+delete` even when both were assessed at once (public #332).
        # Holding a key does not ask by itself. With confirmations off,
        # nothing asks; deny rules still hold.
        if v.action == "allow":
            again = self.rule_check(cmd)
            if again is not None and again.action != "allow":
                v = Verdict(again.action, again.reason, v.risk, v.decision_ms, v.backend)
        if v.action == "allow" and v.fast and (self.held_keys() or self.mouse_held()):
            # The fast path was granted with nothing held. A key or button
            # the line into a chord the decider never saw: fail closed.
            v = Verdict(
                "confirm", "a key or mouse button is held (fast path withdrawn)", None, v.decision_ms, v.backend
            )
        if v.action == "confirm" and not self.confirmations:
            return Verdict("allow", v.reason + " (confirmations off)", v.risk, v.decision_ms, v.backend)
        return v

    async def finalize(self, cmd: Command, v: Verdict) -> Verdict:
        """Ask the user for confirmation in command order."""
        v = self.ordered_verdict(cmd, v)
        if v.action == "confirm" and self.live:
            ok = False
            if self.confirm is not None:
                try:
                    ok = await self.confirm(cmd, v)
                except Exception:
                    ok = False
            if ok:
                v.action, v.reason = "allow", v.reason + " (confirmed by user)"
            else:
                v.action, v.reason = "deny", v.reason + " (not confirmed)"
        if v.action != "deny":
            if cmd.verb == "hold":
                self.held.add(cmd.args["key"])
            elif cmd.verb == "release":
                if cmd.args["key"] == "all":
                    self.held.clear()
                else:
                    self.held.discard(cmd.args["key"])
        return v


async def terminal_confirm(cmd: Command, verdict: Verdict) -> bool:
    prompt = f"\n[confirm] {describe_command(cmd)}  ({verdict.reason}). Run it? [y/N] "
    try:
        answer = await asyncio.wait_for(asyncio.to_thread(input, prompt), timeout=60)
    except Exception:
        return False
    return answer.strip().lower() in {"y", "yes"}
