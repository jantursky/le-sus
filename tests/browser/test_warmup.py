"""The scanner runtime is fetched when somebody reaches for the intake, and not before."""
import unittest

from harness import SLOW, Demo


def runtime(url):
    return "/pyodide/" in url or url.endswith("/lesus.zip")


class WarmUp(Demo):
    def loading(self, act):
        """Does `act` and waits until the whole scanner has been asked for."""
        self.assertEqual([u for u in self.requests if runtime(u)], [])
        with self.context.expect_event("request", lambda r: r.url.endswith("/lesus.zip"), timeout=SLOW) as scanner:
            act()
        scanner.value.response().finished()
        # Nothing was scanned: the intake is still there.
        self.assertTrue(self.page.locator("#drop").is_visible())

    def test_reading_only_requests_no_runtime(self):
        # Away from the intake, as the pointer of someone scrolling with a wheel.
        self.page.mouse.move(5, 600)
        for _ in range(6):
            self.page.mouse.wheel(0, 900)
            self.page.wait_for_timeout(200)
        self.page.wait_for_load_state("networkidle")
        self.assertEqual([u for u in self.requests if runtime(u)], [])

    def test_hover(self):
        self.loading(lambda: self.page.hover("#drop"))

    def test_focus(self):
        self.loading(lambda: self.page.focus("#choose-file"))

    def test_dragging_a_file_over_the_page(self):
        self.loading(lambda: self.page.evaluate(
            "() => { const data = new DataTransfer(); data.items.add(new File(['x'], 'a.js'));"
            " document.querySelector('footer').dispatchEvent(new DragEvent('dragenter', { bubbles: true, cancelable: true, dataTransfer: data })); }"
        ))


if __name__ == "__main__":
    unittest.main()
