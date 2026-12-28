import { errorText } from "../lib/plain.js";

export default function ErrorBanner({ error }) {
  return (
    error && (
      <div className="error-banner" role="alert">
        {errorText(error)}
      </div>
    )
  );
}
