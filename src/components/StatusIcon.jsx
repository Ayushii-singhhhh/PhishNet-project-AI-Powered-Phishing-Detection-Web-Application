import Icon from "./Icon.jsx";

// A round, coloured mark. Tones: bad, warn, good, info, unknown.
export default function StatusIcon({ tone }) {
  return (
    <span className={`status-icon ${tone}`}>
      <Icon name={tone} size={16} />
    </span>
  );
}
