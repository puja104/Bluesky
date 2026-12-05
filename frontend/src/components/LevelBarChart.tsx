import { useId, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { AssetRiskLevel } from "../api/types";
import { levelLabel } from "../format";
import { LevelIcon } from "./RiskBadge";

export interface LevelCount {
  level: AssetRiskLevel;
  count: number;
}

interface Props {
  title: string;
  subtitle?: string;
  rows: LevelCount[];
  unit: [singular: string, plural: string];
  /** Accessible summary of the whole chart. */
  description: string;
}

const ROW_HEIGHT = 38;
const AXIS_BAND = 28;
const LABEL_WIDTH = 158;

/** A round axis maximum (1, 2, 5 or 10 x a power of ten) at or above the largest count. */
export function niceMax(value: number): number {
  if (value <= 1) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 5, 10].find((m) => m * power >= value) ?? 10;
  return step * power;
}

/**
 * Counts per risk level as horizontal bars, in level order (the order means
 * something, so it is kept rather than sorted by size).
 *
 * Follows the dashboard's chart rules: one baseline, bars at most 24px thick
 * with 4px rounded ends, the value at the bar tip, each row labelled with the
 * level's icon and name (colour is never the only cue), a hover/focus tooltip
 * and a table view with the same numbers.
 */
export function LevelBarChart({ title, subtitle, rows, unit, description }: Props) {
  const [showTable, setShowTable] = useState(false);
  const titleId = useId();
  const data = rows.map((row) => ({ ...row, label: levelLabel(row.level) }));
  const max = Math.max(...rows.map((r) => r.count));
  const noun = (n: number) => (n === 1 ? unit[0] : unit[1]);

  return (
    <figure className="card chart-figure" aria-labelledby={titleId}>
      <div className="card-header">
        <div>
          <h2 id={titleId}>{title}</h2>
          {subtitle && <p>{subtitle}</p>}
        </div>
        <button
          type="button"
          className="link nowrap"
          onClick={() => setShowTable((v) => !v)}
          aria-pressed={showTable}
        >
          {showTable ? "Show chart" : "Show table"}
        </button>
      </div>

      {showTable ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Risk level</th>
                <th scope="col" className="num">
                  {unit[1].charAt(0).toUpperCase() + unit[1].slice(1)}
                </th>
              </tr>
            </thead>
            <tbody>
              {data.map((row) => (
                <tr key={row.level}>
                  <td>
                    <span className="badge">
                      <LevelIcon level={row.level} />
                      {row.label}
                    </span>
                  </td>
                  <td className="num">{row.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div role="img" aria-label={description} style={{ height: rows.length * ROW_HEIGHT + AXIS_BAND }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} layout="vertical" margin={{ top: 0, right: 36, bottom: 0, left: 0 }}>
              <CartesianGrid horizontal={false} />
              <XAxis
                type="number"
                domain={[0, niceMax(max)]}
                allowDecimals={false}
                tickLine={false}
                axisLine={false}
                fontSize={12}
              />
              <YAxis
                type="category"
                dataKey="label"
                width={LABEL_WIDTH}
                tickLine={false}
                axisLine={{ className: "recharts-cartesian-axis-line" }}
                tick={(props: { x?: number | string; y?: number | string; index?: number }) => {
                  const row = data[props.index ?? -1];
                  if (!row) return <g />;
                  const x = Number(props.x ?? 0);
                  const y = Number(props.y ?? 0);
                  return (
                    <g transform={`translate(${x - LABEL_WIDTH + 8},${y})`}>
                      <g transform="translate(0,-7)">
                        <LevelIcon level={row.level} />
                      </g>
                      <text x={22} dy="0.35em" className="tick-label">
                        {row.label}
                      </text>
                      {row.count === 0 && (
                        // Recharts draws no bar (and so no label) for zero; show it at the baseline.
                        <text x={LABEL_WIDTH + 6} dy="0.35em" className="bar-value">
                          0
                        </text>
                      )}
                    </g>
                  );
                }}
              />
              <Tooltip
                cursor={{ fill: "var(--surface-sunken)" }}
                content={({ active, payload }) => {
                  const item = payload?.[0]?.payload as (typeof data)[number] | undefined;
                  if (!active || !item) return null;
                  return (
                    <div className="chart-tooltip">
                      <strong>
                        {item.count} {noun(item.count)}
                      </strong>
                      <span>{item.label}</span>
                    </div>
                  );
                }}
              />
              <Bar dataKey="count" maxBarSize={24} radius={[0, 4, 4, 0]} isAnimationActive={false}>
                {data.map((row) => (
                  <Cell key={row.level} className={`bar-${row.level}`} />
                ))}
                <LabelList
                  dataKey="count"
                  content={(props) => {
                    // Drawn for every row, zero included, just past the bar's end.
                    const x = Number(props.x ?? 0) + Number(props.width ?? 0) + 8;
                    const y = Number(props.y ?? 0) + Number(props.height ?? 0) / 2;
                    return (
                      <text x={x} y={y} dy="0.35em" className="bar-value">
                        {props.value}
                      </text>
                    );
                  }}
                />
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </figure>
  );
}
