// Looks like "Radar" from React Bits, but is drawn with plain lines only. That one, and also a version
// with CSS gradients, froze the screen for more than a second the first time a browser showed it.

const TURN_SECONDS = 3; // the same as in styles.css

// The light behind the beam: thin layers that end at the beam, so it is brightest there. In degrees.
const TRAIL = Array.from({ length: 60 }, (_, i) => 234 * ((i + 1) / 60) ** 2);

// [direction in degrees, distance from the middle, from 0 to 1]
const BLIPS = [[7, 0.78], [41, 0.33], [124, 0.68], [215, 0.55], [294, 0.86], [333, 0.42]];
const SPECKS = Array.from({ length: 16 }, (_, i) => [(i * 137.5) % 360, Math.sqrt((i + 1) / 19)]);

// Each dot lights up when the beam passes it.
function place([direction, distance]) {
  const angle = (direction * Math.PI) / 180;
  return {
    left: `${50 + 45.45 * distance * Math.cos(angle)}%`,
    top: `${50 + 45.45 * distance * Math.sin(angle)}%`,
    animationDelay: `${(direction / 360 - 1) * TURN_SECONDS}s`,
  };
}

export default function Radar({ tone }) {
  return (
    <div className={`radar ${tone}`} aria-hidden="true">
      <svg className="radar-beam" viewBox="-110 -110 220 220">
        <g transform="scale(1 -1)">
          {TRAIL.map((angle) => (
            <circle key={angle} r="50" pathLength="360" strokeDasharray={`${angle} 360`} />
          ))}
        </g>
        <path className="glow" d="M0 0H100" />
        <path className="line" d="M0 0H100" />
      </svg>
      <svg className="radar-dial" viewBox="-110 -110 220 220">
        <circle r="2.5" />
        {[1, 2, 3, 4, 5].map((n) => (
          <circle key={n} r={(n * 100) / 6} />
        ))}
        {[30, 60, 120, 150].map((angle) => (
          <path key={angle} className="faint" d="M0-100V100" transform={`rotate(${angle})`} />
        ))}
        <path d="M0-100V100M-100 0H100" />
        <path className="marks" d="M0-100V100M-100 0H100" />
        <circle className="rim" r="100" />
        <circle className="ticks" r="101.4" pathLength="180" />
        <circle className="long ticks" r="102.6" pathLength="36" />
        <circle className="faint" r="106.5" />
      </svg>
      {SPECKS.map((speck) => (
        <i key={speck} className="speck" style={place(speck)} />
      ))}
      {BLIPS.map((blip) => (
        <i key={blip} style={place(blip)} />
      ))}
    </div>
  );
}
