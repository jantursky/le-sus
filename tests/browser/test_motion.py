"""Decorative motion can be stopped, and does not start where the system asks for less of it."""
import unittest

from harness import Demo, expect

LOOPING = "() => document.getAnimations().filter((a) => a.playState === 'running' && a.effect.getTiming().iterations === Infinity).length"
PICTURE = "() => document.querySelector('.backdrop').toDataURL()"


class Moving(Demo):
    """Shared steps; it has no tests of its own."""

    def setUp(self):
        super().setUp()
        # A late font changes the page's height, and a new size paints the backdrop anew even when it is still.
        self.page.wait_for_load_state("networkidle")
        self.page.evaluate("() => document.fonts.ready.then(() => {})")
        self.page.wait_for_timeout(500)

    def moves(self):
        """Whether the backdrop is painted anew within a second."""
        before = self.page.evaluate(PICTURE)
        self.page.wait_for_timeout(1000)
        return self.page.evaluate(PICTURE) != before

    def show_decorations(self):
        self.page.evaluate("() => document.body.classList.add('dragging')")


class Pause(Moving):
    def test_pause_stops_the_backdrop_and_looping_decorations(self):
        button = self.page.get_by_role("button", name="Pause motion")
        self.show_decorations()
        self.assertTrue(self.moves())
        self.assertGreater(self.page.evaluate(LOOPING), 0)
        button.click()
        expect(button).to_have_attribute("aria-pressed", "true")
        self.assertFalse(self.moves())
        self.assertEqual(self.page.evaluate(LOOPING), 0)
        button.click()
        self.assertTrue(self.moves())
        self.assertGreater(self.page.evaluate(LOOPING), 0)


class Reduced(Moving):
    context_options = {"reduced_motion": "reduce"}

    def test_nothing_loops_when_the_system_asks_for_less_motion(self):
        self.show_decorations()
        self.assertEqual(self.page.evaluate(LOOPING), 0)
        self.assertFalse(self.moves())
        expect(self.page.locator("#motion")).to_be_hidden()

if __name__ == "__main__":
    unittest.main()
