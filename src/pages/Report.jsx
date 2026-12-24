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
  const [error, setError] = useState(null);

  useTitle(
    report
      ? `${report.verdict?.label || "Report"} (${report.domain || report.host}) — PhishNet`
      : "Scan report — PhishNet"
  );

  useEffect(() => {
    if (hasMatchingState) {
      setReport(stateReport);
      setLoading(false);
      setError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    getReport(id)
      .then((data) => {
        if (!cancelled) {
          setReport(data);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setReport(null);
          setError(err);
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

  if (error && error.status !== 404) {
    return (
      <section className="panel">
        <h1>Could not open this report</h1>
        <p className="muted">{error.message}</p>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => window.location.reload()}
        >
          Try again
        </button>
      </section>
    );
  }

  if (!report) {
    return (
      <section className="panel">
        <h1>Report not found</h1>
        <p className="muted">
          This report does not exist or has been deleted. Reports are kept for
          90 days, or until the person who made them clears their history.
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
