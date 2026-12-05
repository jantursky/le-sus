"""What someone without sight or a mouse is told, and where the keyboard is left."""
import re
import unittest

from harness import SLOW, Demo, expect


class Announcements(Demo):
    def live(self):
        return self.page.get_by_role("status").and_(self.page.locator("#live"))

    def test_scan_start_moves_focus_to_the_progress_and_names_the_stage(self):
        self.page.focus("#sample")
        self.page.keyboard.press("Enter")
        expect(self.page.get_by_role("region", name="Scan in progress")).to_be_focused()
        expect(self.live()).to_have_text(re.compile("Loading the scanner|Inspecting invoice_helper"))
        self.report()
        expect(self.page.locator("#verdict-title")).to_be_focused()
        expect(self.live()).to_have_text(re.compile(r"Verdict: High risk indicators\. \d+ findings\."))

    def test_filtering_says_how_many_findings_are_left(self):
        self.sample()
        everything = self.page.locator(".finding").count()
        high = self.page.locator(".finding.high").count()
        self.page.focus('#counts button[data-severity="high"]')
        self.page.keyboard.press("Enter")
        expect(self.live()).to_have_text("%d of %d findings shown." % (high, everything))

    def test_cancelling_returns_focus_to_the_intake(self):
        self.page.focus("#sample")
        self.page.keyboard.press("Enter")
        self.page.focus("#cancel")
        self.page.keyboard.press("Enter")
        expect(self.page.locator("#choose-file")).to_be_focused()
        expect(self.live()).to_have_text("Scan cancelled.")

    def test_an_error_is_an_alert(self):
        self.page.click("#tab-package")
        self.page.fill("#package", "npm:Not A Name")
        self.page.press("#package", "Enter")
        expect(self.page.get_by_role("alert")).not_to_be_empty(timeout=SLOW)
        expect(self.page.locator("#package")).to_be_focused()

    def test_focus_stays_visible_while_claude_is_asked(self):
        self.sample()
        self.page.fill("#key", "sk-ant-not-a-real-key")
        self.page.focus("#explain-send")
        self.page.keyboard.press("Enter")
        expect(self.page.locator("#explain-send")).to_be_visible(timeout=SLOW)
        expect(self.page.locator("#explain-answer")).to_be_visible()
        expect(self.page.locator("#explain-send")).to_be_focused()

    def test_the_footer_can_be_seen_at_the_end_of_the_page(self):
        self.page.set_viewport_size({"width": 1280, "height": 900})
        self.page.evaluate("scrollTo(0, document.body.scrollHeight)")
        self.page.focus("footer a[href='#privacy']")
        expect(self.page.locator("footer .wrap")).to_have_css("opacity", "1")

    def test_the_privacy_link_of_the_footer_opens_a_closed_answer(self):
        self.page.click("#privacy summary")
        expect(self.page.locator("#privacy")).not_to_have_attribute("open", "")
        self.page.click("footer a[href='#privacy']")
        expect(self.page.locator("#privacy")).to_have_attribute("open", "")


if __name__ == "__main__":
    unittest.main()
