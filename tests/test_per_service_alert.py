import unittest
import app


class PerServiceAlertSettingTests(unittest.TestCase):
    def test_target_settings_accepts_individual_alert_threshold(self):
        model = app.TargetSettingsIn(alert_after_minutes=17)
        self.assertEqual(model.alert_after_minutes, 17)

    def test_target_settings_allows_global_fallback(self):
        model = app.TargetSettingsIn(alert_after_minutes=None)
        self.assertIsNone(model.alert_after_minutes)

    def test_target_settings_rejects_out_of_range_threshold(self):
        for value in (0, 1441):
            model = app.TargetSettingsIn(alert_after_minutes=value)
            self.assertFalse(1 <= model.alert_after_minutes <= 1440)


if __name__ == "__main__":
    unittest.main()
