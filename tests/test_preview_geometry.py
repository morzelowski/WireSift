import unittest
from unittest.mock import Mock, patch

from wiresift.preview_geometry import WindowPlacement, capture_preview_geometry, restore_preview_geometry


class PreviewGeometryTests(unittest.TestCase):
    def setUp(self):
        self.window = Mock()
        self.window.state.return_value = "normal"
        self.window.winfo_exists.return_value = True
        self.window.winfo_viewable.return_value = True
        self.window.winfo_width.return_value = 800
        self.window.winfo_height.return_value = 460
        self.window.winfo_screenwidth.return_value = 1280
        self.window.winfo_screenheight.return_value = 900
        self.window.wm_geometry.return_value = "800x460+100+120"
        self.window.tk.call.return_value = "aqua"
        self.window.tk.getboolean = bool
        self.window.attributes.return_value = False

    def test_capture_normal_bounds_without_reusing_edge_anchors(self):
        self.assertEqual(capture_preview_geometry(self.window), WindowPlacement(800, 460, 100, 120))
        for geometry in ("800x460-100+120", "800x460+100-120", "800x460+-100+120", "invalid"):
            with self.subTest(geometry=geometry):
                self.window.wm_geometry.return_value = geometry
                self.assertEqual(capture_preview_geometry(self.window), WindowPlacement(800, 460))
        self.window.tk.call.return_value = "x11"
        self.window.wm_geometry.return_value = "800x460+100+120"
        self.assertEqual(capture_preview_geometry(self.window), WindowPlacement(800, 460))

    def test_capture_ignores_hidden_zoomed_and_unrealized_windows(self):
        for state in ("iconic", "withdrawn", "zoomed"):
            self.window.state.return_value = state
            self.assertIsNone(capture_preview_geometry(self.window))
        self.window.state.return_value = "normal"
        self.window.attributes.return_value = True
        self.assertIsNone(capture_preview_geometry(self.window))
        self.window.attributes.return_value = False
        self.window.winfo_viewable.return_value = False
        self.assertIsNone(capture_preview_geometry(self.window))
        self.window.winfo_viewable.return_value = True
        self.window.winfo_width.return_value = 1
        self.assertIsNone(capture_preview_geometry(self.window))
        self.window.winfo_width.return_value = 800
        self.window.winfo_exists.return_value = False
        self.assertIsNone(capture_preview_geometry(self.window))

    def test_restore_keeps_position_on_current_primary_aqua_display(self):
        self.assertEqual(restore_preview_geometry(self.window, WindowPlacement(800, 460, 100, 120)),
                         "800x460+100+120")
        self.assertEqual(restore_preview_geometry(self.window, WindowPlacement(800, 460, 1200, 100)), "800x460")

    def test_restore_discards_position_when_display_disappears_or_rectangle_crosses_a_gap(self):
        self.window.tk.call.return_value = "win32"
        saved = WindowPlacement(520, 360, 1540, 100)
        with patch("wiresift.preview_geometry._windows_work_area", return_value=(1400, 0, 2400, 800)) as work_area:
            self.assertEqual(restore_preview_geometry(self.window, saved), "520x360+1540+100")
            work_area.assert_called_once_with(1540, 100, 2060, 460)
            work_area.return_value = None
            self.assertEqual(restore_preview_geometry(self.window, saved), "520x360")
            work_area.return_value = (1400, 0, 1900, 800)
            self.assertEqual(restore_preview_geometry(self.window, saved), "520x360")

    def test_restore_without_monitor_evidence_uses_compositor_and_bounded_size(self):
        for backend in ("x11", "wayland"):
            with self.subTest(backend=backend):
                self.window.tk.call.return_value = backend
                self.assertEqual(restore_preview_geometry(self.window, WindowPlacement(20_000, 900, 200, 200)),
                                 "1184x804")
        self.assertEqual(restore_preview_geometry(self.window, None), "640x420")
        self.assertEqual(restore_preview_geometry(self.window, WindowPlacement(80, 60)), "360x230")

    def test_restore_ignores_unsigned_and_incomplete_position(self):
        for x, y in ((-100, 100), (100, -100), (None, 100), (100, None), (True, 100), (650_000, 100)):
            with self.subTest(x=x, y=y):
                self.assertEqual(restore_preview_geometry(self.window, WindowPlacement(800, 460, x, y)), "800x460")
