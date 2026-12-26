import { useEffect, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";

import { getReport } from "../api.js";
import ReportView, { ResultBar } from "../components/ReportView.jsx";
import { t } from "../lib/language.js";
import { errorText } from "../lib/plain.js";
import useTitle from "../lib/useTitle.js";

export default function Report() {
  const { id } = useParams();
  const location = useLocation();
  const stateReport = location.state?.report;
  const hasMatchingState = stateReport && stateReport.id === id;

  const [report, setReport] = useState(hasMatchingState ? stateReport : null);
  const [loading, setLoading] = useState(!hasMatchingState);
  const [error, setError] = useState(null);

  const label = t.verdicts[report?.verdict?.id]?.label || t.report.title;
  useTitle(report ? `${label} (${report.domain || report.host}) — PhishNet` : `${label} — PhishNet`);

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

  let body;
  if (loading) {
    body = (
      <p className="muted" style={{ margin: 0 }}>
        {t.report.loading}
      </p>
    );
  } else if (error && error.code !== "not_found") {
    body = (
      <>
        <h1>{t.report.failed}</h1>
        <p className="muted">{errorText(error)}</p>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => window.location.reload()}
        >
          {t.result.tryAgain}
        </button>
      </>
    );
  } else if (!report) {
    body = (
      <>
        <h1>{t.report.notFound}</h1>
        <p className="muted">{t.report.notFoundText}</p>
        <Link to="/" className="btn btn-primary">
          {t.menu.check}
        </Link>
      </>
    );
  }

  return (
    <>
      <ResultBar report={report} />
      {body ? <section className="panel">{body}</section> : <ReportView report={report} />}
    </>
  );
}
