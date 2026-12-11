import { useEffect, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";

import { getReport } from "../api.js";
import ReportView from "../components/ReportView.jsx";
import ScanBox from "../components/ScanBox.jsx";
import useTitle from "../lib/useTitle.js";

export default function Report() {
  const { id } = useParams();
  const location = useLocation();
  const stateReport = location.state?.report;
  const hasMatchingState = stateReport && stateReport.id === id;

  const [report, setReport] = useState(hasMatchingState ? stateReport : null);
  const [loading, setLoading] = useState(!hasMatchingState);
  const [notFound, setNotFound] = useState(false);

  useTitle(
    report
      ? `${report.verdict?.label || "Report"} (${report.domain || report.host}) — PhishNet`
      : "Scan report — PhishNet"
  );

  useEffect(() => {
    if (hasMatchingState) {
      setReport(stateReport);
      setLoading(false);
      setNotFound(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setNotFound(false);

    getReport(id)
      .then((data) => {
        if (!cancelled) {
          setReport(data);
          setLoading(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setReport(null);
          setNotFound(true);
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [id, hasMatchingState, stateReport]);

  if (loading) {
    return (
      <section className="panel">
        <p className="muted" style={{ margin: 0 }}>
          Loading scan report...
        </p>
      </section>
    );
  }

  if (notFound || !report) {
    return (
      <section className="panel">
        <h1>Report not found</h1>
        <p className="muted">
          That scan report ID does not exist or may have been removed.
        </p>
        <Link to="/" className="btn btn-primary">
          Check a link
        </Link>
      </section>
    );
  }

  return (
    <>
      <ReportView report={report} />

      <section className="panel">
        <h2>Check another link</h2>
        <ScanBox compact />
      </section>
    </>
  );
}
