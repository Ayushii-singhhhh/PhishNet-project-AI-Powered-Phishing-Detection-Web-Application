import { Link } from "react-router-dom";

const MARKED = /(\[[^\]]+\]\([^)]+\)|`[^`]+`|\*\*[^*]+\*\*)/;

// One text from src/text/, with its [links](/about), `addresses` and **bold** parts.
export function Rich({ text }) {
  return text.split(MARKED).map((part, i) => {
    const link = part.match(/^\[(.+)\]\((.+)\)$/);
    if (link) {
      const [, label, target] = link;
      if (target.startsWith("/")) {
        return (
          <Link key={i} to={target}>
            {label}
          </Link>
        );
      }
      const newTab = target.startsWith("https:") && {
        target: "_blank",
        rel: "noopener noreferrer",
      };
      return (
        <a key={i} href={target} {...newTab}>
          {label}
        </a>
      );
    }
    if (part.startsWith("`")) {
      return (
        <span key={i} className="mono">
          {part.slice(1, -1)}
        </span>
      );
    }
    if (part.startsWith("**")) return <strong key={i}>{part.slice(2, -2)}</strong>;
    return part;
  });
}

// A longer text: "## " starts a heading, a list of texts becomes a bulleted list.
export default function Prose({ blocks }) {
  return blocks.map((block, i) => {
    if (Array.isArray(block)) {
      return (
        <ul key={i}>
          {block.map((item) => (
            <li key={item}>
              <Rich text={item} />
            </li>
          ))}
        </ul>
      );
    }
    if (block.startsWith("## ")) return <h2 key={i}>{block.slice(3)}</h2>;
    return (
      <p key={i}>
        <Rich text={block} />
      </p>
    );
  });
}
