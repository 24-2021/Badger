import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.ui_crawler import crawl_ui, parse_ui_nodes, plan_actions, screen_signature


XML_A = '''<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.demo.app" clickable="false" bounds="[0,0][1080,1920]">
    <node index="0" text="首页" resource-id="com.demo.app:id/home" class="android.widget.Button" package="com.demo.app" clickable="true" enabled="true" bounds="[0,1700][270,1920]" />
    <node index="1" text="我的" resource-id="com.demo.app:id/mine" class="android.widget.Button" package="com.demo.app" clickable="true" enabled="true" bounds="[810,1700][1080,1920]" />
    <node index="2" text="删除" resource-id="com.demo.app:id/delete" class="android.widget.Button" package="com.demo.app" clickable="true" enabled="true" bounds="[0,100][300,200]" />
    <node index="3" text="去支付" resource-id="com.demo.app:id/pay" class="android.widget.Button" package="com.demo.app" clickable="true" enabled="true" bounds="[400,100][700,200]" />
    <node index="4" text="" resource-id="com.demo.app:id/search" class="android.widget.EditText" package="com.demo.app" clickable="true" enabled="true" bounds="[0,300][800,400]" />
    <node index="5" text="允许" resource-id="com.android.permissioncontroller:id/allow" class="android.widget.Button" package="com.android.permissioncontroller" clickable="true" enabled="true" bounds="[400,900][700,1000]" />
  </node>
</hierarchy>
'''

XML_B = '''<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node text="" class="android.widget.FrameLayout" package="com.demo.app" clickable="false" bounds="[0,0][1080,1920]">
    <node text="返回" class="android.widget.Button" package="com.demo.app" clickable="true" bounds="[0,0][200,120]" />
    <node text="订单详情" resource-id="com.demo.app:id/order" class="android.widget.TextView" package="com.demo.app" clickable="true" bounds="[100,500][900,650]" />
  </node>
</hierarchy>
'''


class Capture:
    def __init__(self):
        self.cursor = 0
        self.events = []

    def add(self, url):
        self.cursor += 1
        self.events.append({"id": self.cursor, "method": "GET", "url": url, "host": "api.demo.test", "status": 200})
        return self.cursor

    def poll(self, after=0, limit=100):
        return {"events": [item for item in self.events if item["id"] > after][:limit], "cursor": self.cursor}

    def snapshot(self):
        return list(self.events)


class FakeUI:
    def __init__(self):
        self.screen = "A"
        self.calls = []
        self.capture = Capture()

    def ui_dump(self):
        self.calls.append(("dump", self.screen))
        return {"xml": XML_A if self.screen == "A" else XML_B, "path": ""}

    def ui_tap(self, x, y):
        self.calls.append(("tap", x, y, self.screen))
        if self.screen == "A" and 810 <= x <= 1080 and 1700 <= y <= 1920:
            self.screen = "B"
            self.capture.add("https://api.demo.test/api/v1/orders")
        elif self.screen == "A":
            self.capture.add("https://api.demo.test/api/v1/home")

    def shell(self, command, timeout=20):
        self.calls.append(("shell", command, self.screen))
        if command.endswith("KEYCODE_BACK") and self.screen == "B":
            self.screen = "A"

    def ui_swipe(self, *args):
        self.calls.append(("swipe",) + tuple(args))

    def launch_app(self, package):
        self.calls.append(("launch", package))
        self.screen = "A"


def test_parse_and_signature_are_stable():
    nodes = parse_ui_nodes(XML_A)
    assert len(nodes) == 7
    assert nodes[1]["text"] == "首页"
    assert nodes[1]["x"] == 135
    sig_a = screen_signature(nodes, "com.demo.app")
    assert sig_a.startswith("com.demo.app:")
    assert sig_a == screen_signature(parse_ui_nodes(XML_A), "com.demo.app")


def test_plan_skips_destructive_navigation_and_system_ui():
    nodes = parse_ui_nodes(XML_A)
    planned = plan_actions(nodes, "com.demo.app", limit=10)
    labels = [item.get("text") for item in planned if not item.get("skipped")]
    assert "首页" in labels
    assert "我的" in labels
    assert "删除" not in labels
    assert "去支付" not in labels
    assert "允许" not in labels
    skipped = {item.get("text") for item in planned if item.get("skipped")}
    assert {"删除", "去支付"} <= skipped


def test_plan_allows_explicit_text_even_if_denylisted():
    nodes = parse_ui_nodes(XML_A)
    planned = plan_actions(nodes, "com.demo.app", allow_text="删除", limit=10)
    labels = [item.get("text") for item in planned if not item.get("skipped")]
    assert "删除" in labels


def test_crawl_taps_feature_points_attributes_requests_and_backs():
    session = FakeUI()
    result = crawl_ui(
        session,
        "com.demo.app",
        max_actions=3,
        settle_seconds=0,
        max_scrolls=0,
        max_screens=3,
        max_actions_per_screen=2,
    )
    assert result["ok"] is True
    tapped = [action["text"] for action in result["actions"]]
    assert "我的" in tapped
    mine = next(action for action in result["actions"] if action["text"] == "我的")
    assert mine["navigated"] is True
    assert mine["new_events"] >= 1
    assert mine["requests"][0]["url"].endswith("/api/v1/orders")
    assert mine["before_cursor"] < mine["after_cursor"]
    assert any(call[0] == "shell" and "KEYCODE_BACK" in call[1] for call in session.calls)
    assert result["screen_count"] >= 2
    # The destructive and payment nodes are reported but never tapped.
    assert {item["text"] for item in result["skipped"]} >= {"删除", "去支付"}
    assert all("删除" != action["text"] and "去支付" != action["text"] for action in result["actions"])


def test_crawl_allow_destructive_is_opt_in():
    session = FakeUI()
    result = crawl_ui(
        session,
        "com.demo.app",
        max_actions=2,
        settle_seconds=0,
        max_scrolls=0,
        allow_destructive=True,
        max_actions_per_screen=2,
    )
    # "删除" is now eligible, though the bounded run may choose other nodes first.
    assert result["ok"] is True
    assert not any(item["text"] == "删除" for item in result["skipped"])


class FailingTapUI(FakeUI):
    def ui_tap(self, x, y):
        self.calls.append(("tap_fail", x, y, self.screen))
        raise RuntimeError("tap failed")


def test_crawl_respects_max_actions_when_taps_fail():
    session = FailingTapUI()
    result = crawl_ui(
        session,
        "com.demo.app",
        max_actions=5,
        settle_seconds=0,
        max_scrolls=0,
        max_screens=3,
        max_actions_per_screen=4,
    )
    assert result["ok"] is True
    assert 1 <= result["action_count"] <= 5
    assert len(result["actions"]) == result["action_count"]
    assert result["errors"]
