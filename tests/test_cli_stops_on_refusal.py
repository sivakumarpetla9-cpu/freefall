"""The CLI planner stops when an action fails or the user declines it.

Ports public #296 (Theskr142). A declined or failed line inside `point`
already stops the run (#92); this covers every mutating line. The app's
brain (SessionBrain) stops or recovers on each line itself and is
unchanged.
"""

import asyncio

from freefall.commands import parse_line
from freefall.decide.fake import FakeDecider

from test_brain import make


def test_user_takeover_during_typing_stops_the_line_and_queued_enter():
    from freefall.act.interrupt import UserInputMonitor

    script = 'type "' + "x" * 45 + '"\npress return\ndone "filled"\n'
    brain, provider, backend, _ = make(script, dry_run=False, app_response_timeout_s=0.01)
    provider.chunk = len(script)
    brain.executor.live = True
    output = []
    brain.print = output.append
    monitor = UserInputMonitor(brain.killswitch)
    brain.executor.user_event_count = lambda: monitor.user_events
    post = backend.post

    def take_over(event):
        post(event)
        if event.kind == "unicode":
            monitor.handle("mouse_down", None, tagged=False)

    backend.post = take_over
    result = asyncio.run(brain.run("fill the form"))
    assert result.status == "stopped" and "typing interrupted" in result.summary
    assert [(e.kind, e.text) for e in backend.posted] == [("unicode", "x" * 20)]
    assert [line for line in output if line.startswith("  posted:")] == [f"  posted: {backend.posted[0].describe()}"]


def test_esc_twice_during_typing_still_stops_the_run_with_its_own_reason():
    from freefall.act.interrupt import ESC_KEYCODE, UserInputMonitor

    script = 'type "' + "x" * 45 + '"\npress return\ndone "filled"\n'
    brain, provider, backend, _ = make(script, dry_run=False, app_response_timeout_s=0.01)
    provider.chunk = len(script)
    brain.executor.live = True
    monitor = UserInputMonitor(brain.killswitch)
    brain.executor.user_event_count = lambda: monitor.user_events
    post = backend.post

    def esc_twice(event):
        post(event)
        if event.kind == "unicode":
            monitor.handle("key_down", ESC_KEYCODE, tagged=False, now=10.0)
            monitor.handle("key_down", ESC_KEYCODE, tagged=False, now=10.3)

    backend.post = esc_twice
    result = asyncio.run(brain.run("fill the form"))
    assert result.status == "stopped" and result.summary == "Esc pressed twice"
    assert [(e.kind, e.text) for e in backend.posted] == [("unicode", "x" * 20)]


def test_failed_cli_open_cannot_type_in_the_previous_app():
    script = 'open "Example"\ntype "sample"\npress return\ndone "filled"\n'
    brain, provider, backend, _ = make(script, dry_run=False, max_turns=1, app_response_timeout_s=0.01)
    # The CLI's real open refusal, still with the recording DryRunBackend.
    brain.executor.live = True
    provider.chunk = len(script)  # every line is already queued when open fails
    result = asyncio.run(brain.run("fill the form"))
    assert backend.posted == []
    assert result.status == "stopped" and "open" in result.summary
    assert [t.command for t in result.timings] == ['open "Example"']
    assert "needs the Freefall app client" in result.timings[0].extra["error"]


def test_declined_step_does_not_run_following_keys_or_retry():
    asked = []

    async def decline(cmd, verdict):
        asked.append(cmd.verb)
        return False

    script = 'type "sample"\npress tab\ndone "filled"\n'
    brain, provider, backend, _ = make(
        script, decider=FakeDecider({"risk": 4}), dry_run=False, app_response_timeout_s=0.01
    )
    brain.gate.live = True
    brain.gate.confirm = decline
    result = asyncio.run(brain.run("fill the form"))
    assert asked == ["type"] and backend.posted == []
    assert result.status == "stopped" and len(provider.calls) == 1
    assert [t.extra["verdict"] for t in result.timings] == ["deny"]


def test_typing_no_at_the_prompt_does_not_trigger_another_attempt():
    brain, provider, backend, _ = make(
        'type "sample"\n', decider=FakeDecider({"risk": 4}), dry_run=False, app_response_timeout_s=0.01
    )

    async def decline(cmd, verdict):
        # The input monitor also sees the user's answer in the terminal.
        brain.interrupt("user key_down")
        return False

    brain.gate.live = True
    brain.gate.confirm = decline
    result = asyncio.run(brain.run("fill the form"))
    assert result.status == "stopped" and len(provider.calls) == 1
    assert backend.posted == []


def test_a_declined_release_still_lets_go_where_the_mouse_went_down_before_the_run_stops():
    # The stop comes after the refused release's own let-go, which it
    # would otherwise skip as interrupted.
    async def decline(cmd, verdict):
        return False

    script = 'move 10 72\nhold mouse\nmove 70 74\nrelease mouse\npress tab\ndone "x"\n'
    brain, provider, backend, _ = make(script, decider=ReleaseIsRisky(), dry_run=False, app_response_timeout_s=0.01)
    brain.gate.live = True
    brain.gate.confirm = decline
    result = asyncio.run(brain.run("drag"))
    lines = [t.command for t in result.timings]
    assert result.status == "stopped" and result.summary == "release denied", result.summary
    # The refused release moved back to the press point and let go there.
    assert lines[-2:] == ["move 10 72  [release where pressed]", "release mouse  [release where pressed]"], lines
    kinds = [e.kind for e in backend.posted]
    assert kinds.count("mouse_down") == 1 and kinds[-1] == "mouse_up"
    assert "key_down" not in kinds  # press tab never ran


class ReleaseIsRisky(FakeDecider):
    """Scores only the release as risky, so the hold runs and the release asks."""

    async def decide(self, questions, *, text="", images=(), state=None):
        self.answers = {"risk": 4 if "Proposed action: release" in text else 0, "step_done": 0.0}
        return await super().decide(questions, text=text, images=images, state=state)


class PressIsRisky(FakeDecider):
    async def decide(self, questions, *, text="", images=(), state=None):
        self.answers = {"risk": 4 if "Proposed action: press" in text else 0, "step_done": 0.0}
        return await super().decide(questions, text=text, images=images, state=state)


DRAG = "move 10 72\nhold mouse\nmove 70 74\n"


def lets_go_where_it_went_down(posted):
    """The button went down after the first move; a stop drags it back
    there and lets go there, not where the drag had got to."""
    down = posted[0]  # the first move: where `hold mouse` pressed
    assert down.kind == "mouse_move"
    assert [e.kind for e in posted].count("mouse_down") == 1
    back, up = posted[-2:]
    assert (back.kind, up.kind) == ("mouse_drag", "mouse_up"), [e.describe() for e in posted]
    assert (back.x, back.y) == (up.x, up.y) == (down.x, down.y)


def test_a_declined_line_mid_drag_stops_the_run_and_lets_go_where_the_mouse_went_down():
    # The stop used to come before the let-go, so the executor refused the
    # move back and the button went up where the drag had got to.
    async def decline(cmd, verdict):
        return False

    brain, provider, backend, _ = make(
        DRAG + 'press a\ndone "x"\n', decider=PressIsRisky(), dry_run=False, app_response_timeout_s=0.01
    )
    brain.gate.live = True
    brain.gate.confirm = decline
    result = asyncio.run(brain.run("drag"))
    assert result.status == "stopped" and result.summary == "press denied"
    lets_go_where_it_went_down(backend.posted)


def test_esc_twice_mid_drag_lets_go_where_the_mouse_went_down():
    script = DRAG + 'wait 200\nmove 90 74\ndone "x"\n'
    brain, provider, backend, _ = make(script, dry_run=False, app_response_timeout_s=0.01)
    post = backend.post

    def post_then_esc(ev):
        post(ev)
        if ev.kind == "mouse_drag" and not brain.killswitch.stopped:
            brain.killswitch.trigger("Esc pressed twice")  # mid-drag, over whatever is under it

    backend.post = post_then_esc
    result = asyncio.run(brain.run("drag"))
    assert result.status == "stopped"
    lets_go_where_it_went_down(backend.posted)


def test_release_all_after_a_stop_still_moves_back_first():
    brain, provider, backend, _ = make('done "x"\n', dry_run=False)
    ex = brain.executor
    frame = brain.ring.newest()

    async def go():
        for line in ("move 10 72", "hold mouse", "move 70 74"):
            await ex.execute(parse_line(line, width=frame.width, height=frame.height), frame)
        brain.killswitch.trigger("screen capture failed")  # #337 calls release_all at once
        return ex.release_all()

    released = asyncio.run(go())
    assert [e.kind for e in released] == ["mouse_drag", "mouse_up"]
    lets_go_where_it_went_down(backend.posted)
    assert ex.pressed_at is None and ex.held.button is None


def test_a_release_all_line_still_lets_go_where_the_pointer_is():
    brain, provider, backend, _ = make(DRAG + 'release all\ndone "x"\n', dry_run=False, app_response_timeout_s=0.01)
    asyncio.run(brain.run("drag and drop"))
    kinds = [e.kind for e in backend.posted]
    assert kinds == ["mouse_move", "mouse_down", "mouse_drag", "mouse_up"], kinds
    assert backend.posted[-1].x is None  # up where the drag ended, as planned
