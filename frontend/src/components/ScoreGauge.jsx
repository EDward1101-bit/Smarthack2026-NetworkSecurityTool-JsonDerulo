// The network score as a speedometer: red 0-49, yellow 50-79, green 80-100, with a needle.
// The number and a label sit under it, so colour is never the only signal (NFR-08).
import { ShieldCheck, Siren, TriangleAlert } from "lucide-react";
import { useCountUp } from "../hooks.js";
import { scoreRating } from "../format.js";

const RATING_STYLE = {
  good: { bg: "bg-mint", Icon: ShieldCheck },
  fair: { bg: "bg-sun", Icon: TriangleAlert },
  bad: { bg: "bg-coral", Icon: Siren },
};

// Geometry (SVG units): a half ring around the needle's pivot.
const CX = 160;
const CY = 170;
const R_OUT = 130;
const R_IN = 92;
const R_LABEL = 144; // the numbers sit outside the ring, so the needle never covers them
// [from, to, colour, paler colour used before the first check]
const ZONES = [
  [0, 50, "#ff6b6b", "#ffd0d0"],
  [50, 80, "#ffd60a", "#fff1a8"],
  [80, 100, "#4ade80", "#c4f5d4"],
];

// Score 0 is on the left, 100 on the right, 50 straight up.
function point(score, radius, dx = 0, dy = 0) {
  const angle = Math.PI - (score / 100) * Math.PI;
  return [CX + dx + radius * Math.cos(angle), CY + dy - radius * Math.sin(angle)];
}

function sector(from, to, dx = 0, dy = 0) {
  const [ox1, oy1] = point(from, R_OUT, dx, dy);
  const [ox2, oy2] = point(to, R_OUT, dx, dy);
  const [ix2, iy2] = point(to, R_IN, dx, dy);
  const [ix1, iy1] = point(from, R_IN, dx, dy);
  return `M ${ox1} ${oy1} A ${R_OUT} ${R_OUT} 0 0 1 ${ox2} ${oy2} L ${ix2} ${iy2} A ${R_IN} ${R_IN} 0 0 0 ${ix1} ${iy1} Z`;
}

export default function ScoreGauge({ score, t }) {
  const empty = score === null || score === undefined;
  const shown = useCountUp(empty ? 0 : score, 1100);
  const rating = empty ? null : scoreRating(score, t);
  const style = rating ? RATING_STYLE[rating.key] : null;
  const needleAngle = -90 + (shown / 100) * 180;

  return (
    <div className="mx-auto w-full max-w-md">
      <svg
        viewBox="0 0 320 206"
        className="block h-auto w-full"
        role="img"
        aria-label={empty ? t.gaugeEmpty : `${t.scoreBarLabel(score)}: ${rating.label}`}
      >
        {/* hard shadow, then the three zones with black borders */}
        <path d={sector(0, 100, 5, 5)} fill="#000" />
        {ZONES.map(([from, to, color, pale]) => (
          <path
            key={from}
            d={sector(from, to)}
            fill={empty ? pale : color}
            stroke="#000"
            strokeWidth="3.5"
            strokeLinejoin="round"
          />
        ))}

        {/* ticks every 10 points, longer at the zone edges */}
        {Array.from({ length: 11 }, (_, i) => i * 10).map((v) => {
          const major = [0, 50, 80, 100].includes(v);
          const [x1, y1] = point(v, R_IN - 4);
          const [x2, y2] = point(v, R_IN - (major ? 16 : 10));
          return <line key={v} x1={x1} y1={y1} x2={x2} y2={y2} stroke="#000" strokeWidth={major ? 3.5 : 2} strokeLinecap="round" />;
        })}
        {[0, 50, 80, 100].map((v) => {
          // 0 and 100 go under the ends of the ring; 50 and 80 just outside it.
          const [x, y] = v === 0 || v === 100 ? point(v, (R_OUT + R_IN) / 2, 0, 26) : point(v, R_LABEL);
          return (
            <text key={v} x={x} y={y} textAnchor="middle" dominantBaseline="middle" fontSize="16" fontWeight="700">
              {v}
            </text>
          );
        })}

        {/* needle */}
        {!empty && (
          <g transform={`rotate(${needleAngle} ${CX} ${CY})`}>
            <polygon points={`${CX - 8},${CY} ${CX},${CY - R_IN + 6} ${CX + 8},${CY}`} fill="#000" />
          </g>
        )}
        <circle cx={CX} cy={CY} r="16" fill="#000" />
        <circle cx={CX} cy={CY} r="7" fill="#ffd60a" />
      </svg>

      <p className="mt-1 font-bold leading-none tabular-nums">
        <span className="text-7xl" aria-hidden="true">
          {empty ? "—" : shown}
        </span>
        {!empty && <span className="sr-only">{score}</span>}
        <span className="text-3xl">{t.scoreOutOf}</span>
      </p>
      {rating && (
        <p className={`chip mt-3 ${style.bg}`}>
          <style.Icon className="h-5 w-5" aria-hidden="true" />
          {rating.label}
        </p>
      )}
    </div>
  );
}
