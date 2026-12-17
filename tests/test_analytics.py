import csv
from pathlib import Path
import tempfile
import unittest
from analytics import run
class AnalyticsTest(unittest.TestCase):
    def report(self,events,**kwargs):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"events.csv"
            with p.open("w",newline="") as file:
                writer=csv.writer(file);writer.writerow(["event_id","event_time","account","source_ip","outcome"]);writer.writerows(events)
            return run(p,**kwargs)
    def test_sample_alerts(self):
        result=run(Path(__file__).parents[1]/"data/events.csv")
        self.assertEqual(result["events"],186)
        self.assertEqual(result["rejected"],0)
        self.assertEqual([a["rule"] for a in result["alerts"]],["repeated_failures","success_after_failures"])
    def test_invalid_and_duplicate(self):
        event=["a","2026-01-05T08:00:00+00:00","demo","192.0.2.1","success"]
        result=self.report([event,event,["b","bad","demo","192.0.2.1","success"]])
        self.assertEqual((result["events"],result["rejected"]),(1,2))
    def test_failures_outside_window(self):
        events=[[str(i),f"2026-01-05T0{i}:00:00+00:00","demo","192.0.2.1","failure"] for i in range(5)]
        self.assertEqual(self.report(events)["alerts"],[])
    def test_configurable_threshold_boundary(self):
        events=[[str(i),f"2026-01-05T08:0{i}:00+00:00","demo","192.0.2.1","failure"] for i in range(4)]
        self.assertEqual(len(self.report(events,threshold=3,window_minutes=2)["alerts"]),1)
        self.assertEqual(self.report(events,threshold=5,window_minutes=2)["alerts"],[])
        with self.assertRaises(ValueError):
            self.report(events,threshold=1)
        with self.assertRaises(ValueError):
            self.report(events,window_minutes=0)
    def test_empty(self):
        self.assertEqual(self.report([])["events"],0)
if __name__=="__main__": unittest.main()
