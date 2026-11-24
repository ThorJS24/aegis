// biome-ignore-all lint/suspicious/noArrayIndexKey: the little parts of a device (ports, lights, vents) are drawn in a fixed order and never reordered
import { memo, type SVGProps } from "react";

/**
 * Isometric line-art devices. Everything is built from one projection: x runs down and to the right, y down and to the left,
 * z straight up. A box is three shaded faces; details (ports, lights, screens) are rectangles laid on a face using that face's
 * own coordinates. Each device is drawn around (0, 0), the centre of its footprint on the ground, so the stage can place it anywhere.
 */
type P = [number, number];
const K = Math.cos(Math.PI / 6);
export const proj = (x: number, y: number, z = 0): P => [(x - y) * K, (x + y) * 0.5 - z];
const pts = (a: P[]) => a.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
type PolyProps = Omit<SVGProps<SVGPolygonElement>, "points"> & { p: P[] };
const Poly = ({ p, ...r }: PolyProps) => <polygon points={pts(p)} strokeLinejoin="round" {...r} />;
const Line = ({ p, ...r }: Omit<SVGProps<SVGPolylineElement>, "points"> & { p: P[] }) => <polyline points={pts(p)} fill="none" strokeLinecap="round" strokeLinejoin="round" {...r} />;

const STROKE = "var(--iso-stroke)";
interface Fill { top?: string; left?: string; right?: string; sw?: number }
interface BoxDims { x: number; y: number; z: number; w: number; d: number; h: number }
/** A box: its top, its face towards the lower left and its face towards the lower right. */
const Box = ({ x, y, z, w, d, h, top = "var(--iso-top)", left = "var(--iso-left)", right = "var(--iso-right)", sw = 1.6 }: BoxDims & Fill) => (
  <g stroke={STROKE} strokeWidth={sw}>
    <Poly p={[proj(x, y + d, z), proj(x + w, y + d, z), proj(x + w, y + d, z + h), proj(x, y + d, z + h)]} fill={left} />
    <Poly p={[proj(x + w, y + d, z), proj(x + w, y, z), proj(x + w, y, z + h), proj(x + w, y + d, z + h)]} fill={right} />
    <Poly p={[proj(x, y, z + h), proj(x + w, y, z + h), proj(x + w, y + d, z + h), proj(x, y + d, z + h)]} fill={top} />
  </g>
);
/** Coordinates on each face of a box, so details can be placed by "how far along, how far up". */
const face = (b: BoxDims) => ({
  left: (i: number, c: number): P => proj(b.x + i, b.y + b.d, b.z + c),
  right: (i: number, c: number): P => proj(b.x + b.w, b.y + b.d - i, b.z + c),
  top: (i: number, c: number): P => proj(b.x + i, b.y + c, b.z + b.h),
});
type F2 = (i: number, c: number) => P;
const Rect = ({ f, i, c, w, h, ...r }: { f: F2; i: number; c: number; w: number; h: number } & Omit<SVGProps<SVGPolygonElement>, "points">) => <Poly p={[f(i, c), f(i + w, c), f(i + w, c + h), f(i, c + h)]} {...r} />;
const Dot = ({ f, i, c, r = 1.6, ...rest }: { f: F2; i: number; c: number; r?: number } & SVGProps<SVGEllipseElement>) => { const [cx, cy] = f(i, c); return <ellipse cx={cx} cy={cy} rx={r} ry={r * 0.9} {...rest} />; };
const GLASS = "var(--iso-glass)";

/** The floor shadow every device stands in. */
const Shadow = ({ w, d, grow = 10 }: { w: number; d: number; grow?: number }) => <Poly p={[proj(-grow, -grow + 6, 0), proj(w + grow, -grow + 6, 0), proj(w + grow, d + grow, 0), proj(-grow, d + grow, 0)]} fill="var(--iso-shadow)" stroke="none" />;
/** Shift a device so the middle of its footprint sits at the origin. */
const Centered = ({ w, d, children, kind }: { w: number; d: number; children: React.ReactNode; kind: string }) => { const [cx, cy] = proj(w / 2, d / 2, 0); return <g data-device={kind} transform={`translate(${-cx.toFixed(1)} ${-cy.toFixed(1)})`}>{children}</g>; };

function Laptop({ hostile = false }: { hostile?: boolean }) {
  const W = 60, D = 42, base: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 4 }, f = face(base);
  const lid = (u: number, v: number): P => { const bl = proj(0, 2, 4), br = proj(W, 2, 4), tl = proj(0, -9, 52); return [bl[0] + u * (br[0] - bl[0]) + v * (tl[0] - bl[0]), bl[1] + u * (br[1] - bl[1]) + v * (tl[1] - bl[1])]; };
  const lidPoly = (u0: number, v0: number, u1: number, v1: number) => [lid(u0, v0), lid(u1, v0), lid(u1, v1), lid(u0, v1)];
  return (
    <Centered w={W} d={D} kind="laptop">
      <Shadow w={W} d={D} />
      <Poly p={lidPoly(0, 0, 1, 1)} fill="var(--iso-left)" stroke={STROKE} strokeWidth={2} />
      <Poly p={lidPoly(0.05, 0.07, 0.95, 0.93)} fill={hostile ? "color-mix(in srgb, var(--crit) 12%, var(--surface))" : GLASS} stroke={hostile ? "var(--crit)" : STROKE} strokeWidth={1.3} />
      {hostile ? (
        <g className="iso-screen">
          <Poly p={Array.from({ length: 14 }, (_, i) => { const a = (i / 14) * Math.PI * 2; return lid(0.5 + 0.17 * Math.cos(a), 0.6 + 0.22 * Math.sin(a)); })} fill="color-mix(in srgb, var(--crit) 22%, var(--surface))" stroke="var(--crit)" strokeWidth={1.6} />
          {[0.43, 0.57].map((u) => <Poly key={u} p={[lid(u - 0.035, 0.62), lid(u + 0.035, 0.62), lid(u + 0.035, 0.7), lid(u - 0.035, 0.7)]} fill="var(--crit)" stroke="none" />)}
          <Line p={[lid(0.43, 0.46), lid(0.57, 0.46)]} stroke="var(--crit)" strokeWidth={1.6} />
        </g>
      ) : (
        <g className="iso-screen">
          <Poly p={lidPoly(0.12, 0.45, 0.4, 0.85)} fill="var(--iso-top)" stroke="none" />
          {[0.8, 0.64, 0.48, 0.32].map((v, k) => <Line key={k} p={[lid(0.5, v), lid(k % 2 ? 0.8 : 0.88, v)]} stroke={STROKE} strokeWidth={2.4} opacity={0.55} />)}
        </g>
      )}
      <Box {...base} sw={2} />
      <Rect f={f.top} i={6} c={6} w={W - 12} h={D - 22} fill={GLASS} stroke={STROKE} strokeWidth={1} />
      {Array.from({ length: 4 }, (_, k) => <Line key={k} p={[f.top(6, 6 + ((k + 1) * (D - 22)) / 5), f.top(W - 6, 6 + ((k + 1) * (D - 22)) / 5)]} stroke={STROKE} strokeWidth={0.7} opacity={0.7} />)}
      <Rect f={f.top} i={W / 2 - 9} c={D - 13} w={18} h={8} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.1} />
    </Centered>
  );
}

function Router({ antennas = 2 }: { antennas?: number }) {
  const W = 66, D = 44, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 14 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="router">
      <Shadow w={W} d={D} />
      {Array.from({ length: antennas }, (_, k) => { const x = 12 + k * 18, [bx, by] = proj(x, 8, 14), [tx, ty] = proj(x, 8, 56); return <g key={k}><Line p={[[bx, by], [tx, ty]]} stroke={STROKE} strokeWidth={4} /><Line p={[[bx, by], [tx, ty]]} stroke="var(--iso-top)" strokeWidth={1.8} /><ellipse cx={tx} cy={ty} rx={3.4} ry={3} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.5} /></g>; })}
      <Box {...b} sw={2} />
      {[0, 1, 2, 3].map((k) => <Dot key={k} f={f.left} i={9 + k * 7} c={7} r={1.8} fill={k === 3 ? "var(--iso-led)" : GLASS} stroke={STROKE} strokeWidth={1} />)}
      <Rect f={f.right} i={8} c={4} w={28} h={6} fill={GLASS} stroke={STROKE} strokeWidth={1.4} />
      {[0, 1, 2].map((k) => <Rect key={k} f={f.top} i={30 + k * 11} c={32} w={7} h={5} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />)}
    </Centered>
  );
}

function Switch() {
  const W = 92, D = 36, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 13 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="switch">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2} />
      {Array.from({ length: 8 }, (_, k) => <g key={k}><Rect f={f.left} i={7 + k * 10.2} c={3} w={7} h={7} fill={GLASS} stroke={STROKE} strokeWidth={1.2} /><Dot f={f.left} i={10.5 + k * 10.2} c={11} r={1} fill={k % 3 === 0 ? "var(--iso-led)" : STROKE} stroke="none" /></g>)}
      <Rect f={f.top} i={8} c={8} w={W - 16} h={D - 20} fill="none" stroke={STROKE} strokeWidth={1} opacity={0.7} />
      {[0, 1, 2].map((k) => <Rect key={k} f={f.right} i={7 + k * 8} c={3} w={4.5} h={7} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />)}
    </Centered>
  );
}

function Rack() {
  const W = 46, D = 46, gap = 3, unit = 13;
  return (
    <Centered w={W} d={D} kind="rack">
      <Shadow w={W} d={D} />
      <Box x={1.5} y={1.5} z={0} w={W - 3} d={D - 3} h={unit * 3 + gap * 2} top="var(--iso-stroke)" left="var(--iso-stroke)" right="var(--iso-stroke)" sw={1} />
      {[0, 1, 2].map((k) => {
        const b: BoxDims = { x: 0, y: 0, z: k * (unit + gap), w: W, d: D, h: unit }, f = face(b);
        return (
          <g key={k}>
            <Box {...b} sw={1.9} />
            <Rect f={f.left} i={5} c={4} w={W - 22} h={5} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
            {[0, 1, 2].map((j) => <Dot key={j} f={f.left} i={W - 13 + j * 4} c={6.5} r={1.2} fill={j === 0 || k === 2 ? "var(--iso-led)" : STROKE} stroke="none" />)}
            <Rect f={f.right} i={6} c={4} w={W - 12} h={5} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
          </g>
        );
      })}
    </Centered>
  );
}

function Tower({ mail = false }: { mail?: boolean }) {
  const W = 50, D = 50, H = 92, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: H }, f = face(b);
  return (
    <Centered w={W} d={D} kind="tower">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2.1} />
      {[0, 1, 2].map((k) => { const c = 6 + k * 27; return <g key={k}><Rect f={f.left} i={4} c={c} w={W - 8} h={21} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.7} /><Rect f={f.left} i={7} c={c + 4} w={W - 22} h={5} fill={GLASS} stroke={STROKE} strokeWidth={1} /><Dot f={f.left} i={W - 10} c={c + 11} r={1.7} fill="var(--iso-led)" stroke="none" /></g>; })}
      <Rect f={f.right} i={6} c={34} w={W - 12} h={46} fill={GLASS} stroke={STROKE} strokeWidth={1.7} />
      {mail ? (
        <g><Rect f={f.right} i={11} c={44} w={W - 22} h={26} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.5} /><Line p={[f.right(11, 70), f.right(W / 2, 54), f.right(W - 11, 70)]} stroke={STROKE} strokeWidth={1.5} /></g>
      ) : (
        <g>
          <Line p={[f.right(6, 70), f.right(W - 6, 70)]} stroke={STROKE} strokeWidth={1.4} />
          {[0, 1, 2].map((k) => <Dot key={k} f={f.right} i={11 + k * 4.5} c={75} r={1.1} fill={STROKE} stroke="none" />)}
          <Line p={[f.right(14, 52), f.right(W - 14, 52)]} stroke={STROKE} strokeWidth={2.2} opacity={0.5} />
          <Line p={[f.right(14, 44), f.right(W - 22, 44)]} stroke={STROKE} strokeWidth={2.2} opacity={0.5} />
        </g>
      )}
      {Array.from({ length: 6 }, (_, k) => <Line key={k} p={[f.top(8, 8 + k * 6.8), f.top(W - 8, 8 + k * 6.8)]} stroke={STROKE} strokeWidth={0.8} opacity={0.6} />)}
    </Centered>
  );
}

function Printer() {
  const W = 58, D = 42, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 20 }, f = face(b), tray: BoxDims = { x: 6, y: 4, z: 20, w: W - 12, d: 14, h: 5 };
  return (
    <Centered w={W} d={D} kind="printer">
      <Shadow w={W} d={D} />
      <Poly p={[proj(8, 8, 25), proj(W - 8, 8, 25), proj(W - 8, 6, 44), proj(8, 6, 44)]} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.4} />
      <Box {...b} sw={2} />
      <Box {...tray} sw={1.4} />
      <Rect f={f.left} i={7} c={6} w={W - 14} h={4} fill={STROKE} stroke="none" />
      <Rect f={f.left} i={9} c={11} w={W - 18} h={2.5} fill="var(--iso-top)" stroke="none" />
      <Dot f={f.right} i={9} c={13} r={1.8} fill="var(--iso-led)" stroke="none" />
      <Rect f={f.right} i={14} c={9} w={10} h={7} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
    </Centered>
  );
}

function Rogue() {
  const W = 38, D = 38, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 26 }, f = face(b), [lx, ly] = f.left(W / 2, 14);
  return (
    <Centered w={W} d={D} kind="rogue">
      <Shadow w={W} d={D} />
      {[0, 1].map((k) => { const [bx, by] = proj(8 + k * 22, 6, 26), [tx, ty] = proj(8 + k * 22, 6, 54); return <Line key={k} p={[[bx, by], [tx, ty]]} stroke={STROKE} strokeWidth={2.4} />; })}
      <Box {...b} sw={2} />
      <ellipse cx={lx} cy={ly} rx={8} ry={7} fill={GLASS} stroke={STROKE} strokeWidth={1.8} />
      <ellipse cx={lx} cy={ly} rx={3.4} ry={3} fill="var(--iso-led)" stroke="none" />
      <Rect f={f.right} i={6} c={8} w={W - 12} h={4} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
    </Centered>
  );
}

type FaceIconName = "lock" | "shield" | "eye" | "arrows" | "disk" | "braces" | "hex";
/** Little pictograms drawn on the front face of an appliance, in that face's own (along, up) coordinates around its middle. */
function faceIcon(name: FaceIconName, f: F2) {
  const L = (pts: [number, number][], extra: object = {}) => <Line p={pts.map(([i, c]) => f(i, c))} stroke={STROKE} strokeWidth={1.9} {...extra} />;
  const poly = (pts: [number, number][], fill = GLASS) => <Poly p={pts.map(([i, c]) => f(i, c))} fill={fill} stroke={STROKE} strokeWidth={1.6} />;
  switch (name) {
    case "lock": return <g>{L([[27, 14], [27, 18], [29, 21], [33, 22.5], [37, 21], [39, 18], [39, 14]])}{poly([[24, 4], [42, 4], [42, 14], [24, 14]])}<Dot f={f} i={33} c={9} r={1.6} fill={STROKE} stroke="none" /></g>;
    case "shield": return <g>{poly([[22, 23], [33, 26], [44, 23], [44, 14], [33, 4], [22, 14]])}{L([[28, 14], [32, 10], [39, 18]])}</g>;
    case "eye": return <g>{L([[20, 14], [26, 19], [33, 21], [40, 19], [46, 14], [40, 9], [33, 7], [26, 9], [20, 14]])}<Dot f={f} i={33} c={14} r={4.2} fill={GLASS} stroke={STROKE} strokeWidth={1.6} /><Dot f={f} i={33} c={14} r={1.7} fill="var(--iso-led)" stroke="none" /></g>;
    case "arrows": return <g>{L([[33, 14], [21, 22]])}{L([[33, 14], [45, 22]])}{L([[33, 14], [33, 4]])}<Dot f={f} i={33} c={14} r={3} fill={GLASS} stroke={STROKE} strokeWidth={1.5} /><Dot f={f} i={21} c={22} r={1.8} fill={STROKE} stroke="none" /><Dot f={f} i={45} c={22} r={1.8} fill={STROKE} stroke="none" /><Dot f={f} i={33} c={4} r={1.8} fill={STROKE} stroke="none" /></g>;
    case "braces": return <g>{L([[26, 22], [24, 22], [23, 20], [23, 16], [21, 14], [23, 12], [23, 8], [24, 6], [26, 6]])}{L([[40, 22], [42, 22], [43, 20], [43, 16], [45, 14], [43, 12], [43, 8], [42, 6], [40, 6]])}<Dot f={f} i={30} c={14} r={1.4} fill="var(--iso-led)" stroke="none" /><Dot f={f} i={36} c={14} r={1.4} fill={STROKE} stroke="none" /></g>;
    case "hex": return <g>{poly(Array.from({ length: 6 }, (_, i): [number, number] => [33 + 11 * Math.cos((i / 6) * Math.PI * 2 + Math.PI / 6), 14 + 11 * Math.sin((i / 6) * Math.PI * 2 + Math.PI / 6)]))}<Dot f={f} i={33} c={14} r={3.4} fill="var(--iso-led)" stroke="none" /></g>;
    case "disk": return <g>{L([[33, 22], [33, 8]])}{L([[27, 13], [33, 7], [39, 13]])}{L([[22, 5], [44, 5]])}</g>;
  }
}

function Appliance({ icon, crenel = false }: { icon: FaceIconName; crenel?: boolean }) {
  const W = 66, D = 44, H = 28, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: H }, f = face(b);
  return (
    <Centered w={W} d={D} kind="appliance">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2} />
      {crenel && [[3, 3], [W - 13, 3], [3, D - 13], [W - 13, D - 13]].map(([x, y], k) => <Box key={k} x={x} y={y} z={H} w={10} d={10} h={9} sw={1.5} />)}
      {faceIcon(icon, f.left)}
      <Rect f={f.right} i={8} c={9} w={D - 16} h={4} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
      {[0, 1, 2].map((k) => <Dot key={k} f={f.top} i={W - 12 - k * 6} c={9} r={1.5} fill={k === 0 ? "var(--iso-led)" : STROKE} stroke="none" />)}
    </Centered>
  );
}

function Firewall() {
  const W = 78, D = 30, H = 40, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: H }, f = face(b), rows = 4, rh = H / rows;
  return (
    <Centered w={W} d={D} kind="firewall">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2.1} />
      {Array.from({ length: rows - 1 }, (_, k) => <Line key={`l${k}`} p={[f.left(0, (k + 1) * rh), f.left(W, (k + 1) * rh)]} stroke={STROKE} strokeWidth={1.3} />)}
      {Array.from({ length: rows }, (_, r) => Array.from({ length: Math.floor(W / 20) }, (_, k) => { const i = (k + 1) * 20 - (r % 2 ? 10 : 0); return i > 0 && i < W ? <Line key={`b${r}-${k}`} p={[f.left(i, r * rh), f.left(i, (r + 1) * rh)]} stroke={STROKE} strokeWidth={1.3} /> : null; }))}
      {Array.from({ length: rows - 1 }, (_, k) => <Line key={`r${k}`} p={[f.right(0, (k + 1) * rh), f.right(D, (k + 1) * rh)]} stroke={STROKE} strokeWidth={1.3} />)}
      <Dot f={f.top} i={W - 9} c={D / 2} r={2} fill="var(--iso-led)" stroke={STROKE} strokeWidth={1.1} />
    </Centered>
  );
}

/** One disc of a stack. The ellipse is a circle on the floor seen through the same projection (about 1.22 wide by 0.71 tall per unit of radius). */
function Cyl({ cx, cy, z, r, h }: { cx: number; cy: number; z: number; r: number; h: number }) {
  const [tx, ty] = proj(cx, cy, z + h), [, by] = proj(cx, cy, z), rx = r * 1.2247, ry = r * Math.SQRT1_2;
  return (
    <g stroke={STROKE} strokeWidth={1.8}>
      <path d={`M${tx - rx},${ty} L${tx - rx},${by} A${rx},${ry} 0 0 0 ${tx + rx},${by} L${tx + rx},${ty} Z`} fill="var(--iso-left)" />
      <ellipse cx={tx} cy={ty} rx={rx} ry={ry} fill="var(--iso-top)" />
    </g>
  );
}
function Database() {
  const R = 24;
  return (
    <Centered w={R * 2} d={R * 2} kind="database">
      <Shadow w={R * 2} d={R * 2} grow={8} />
      {[0, 1, 2].map((k) => {
        const [x, y] = proj(R, R, k * 19 + 7);
        return (
          <g key={k}>
            <Cyl cx={R} cy={R} z={k * 19} r={R} h={15} />
            <ellipse cx={x - R * 0.62} cy={y + R * 0.46} rx={1.6} ry={1.4} fill={k === 2 ? "var(--iso-led)" : STROKE} />
            <Line p={[[x - R * 0.3, y + R * 0.6], [x + R * 0.15, y + R * 0.8]]} stroke={STROKE} strokeWidth={1.3} opacity={0.6} />
          </g>
        );
      })}
    </Centered>
  );
}

function Payment() {
  const W = 46, D = 36, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 15 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="payment">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2} />
      <Rect f={f.top} i={6} c={4} w={W - 12} h={8} fill={GLASS} stroke={STROKE} strokeWidth={1.3} />
      {[0, 1, 2].map((r) => [0, 1, 2].map((c) => <Rect key={`${r}${c}`} f={f.top} i={9 + c * 11} c={15 + r * 6.4} w={7} h={4.2} fill="var(--iso-top)" stroke={STROKE} strokeWidth={0.9} />))}
      <Rect f={f.left} i={8} c={9} w={W - 16} h={2.5} fill={STROKE} stroke="none" />
      <Dot f={f.right} i={9} c={8} r={1.6} fill="var(--iso-led)" stroke="none" />
    </Centered>
  );
}

function Phone() {
  const W = 46, D = 38, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 11 }, f = face(b), cradle: BoxDims = { x: 0, y: 0, z: 11, w: W, d: 11, h: 7 };
  return (
    <Centered w={W} d={D} kind="phone">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2} />
      <Box {...cradle} sw={1.7} />
      <Rect f={f.top} i={W - 18} c={15} w={14} h={6} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
      {[0, 1, 2].map((r) => [0, 1, 2].map((c) => <Dot key={`${r}${c}`} f={f.top} i={9 + c * 6} c={16 + r * 5} r={1.3} fill={STROKE} stroke="none" />))}
      <Dot f={f.left} i={W - 8} c={5.5} r={1.5} fill="var(--iso-led)" stroke="none" />
    </Centered>
  );
}

function Containers() {
  const s = 26;
  return (
    <Centered w={58} d={58} kind="containers">
      <Shadow w={58} d={58} />
      {([[0, 0, 0], [32, 0, 0], [0, 32, 0], [32, 32, 0], [16, 16, 22]] as const).map(([x, y, z]) => <Box key={`${x}${y}${z}`} x={x} y={y} z={z} w={s} d={s} h={22} sw={1.8} />)}
    </Centered>
  );
}

function Cabinet() {
  const W = 52, D = 32, H = 74, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: H }, f = face(b);
  return (
    <Centered w={W} d={D} kind="cabinet">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2.1} />
      <Rect f={f.left} i={5} c={6} w={W - 10} h={H - 14} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.6} />
      <Dot f={f.left} i={W / 2} c={H - 28} r={8} fill={GLASS} stroke={STROKE} strokeWidth={1.7} />
      <Line p={[f.left(W / 2, H - 28), f.left(W / 2 + 5, H - 24)]} stroke={STROKE} strokeWidth={1.6} />
      {[0, 1].map((k) => <Dot key={k} f={f.left} i={14 + k * 24} c={H - 46} r={2} fill={k ? STROKE : "var(--iso-led)"} stroke="none" />)}
      <Rect f={f.left} i={12} c={14} w={W - 24} h={10} fill={GLASS} stroke={STROKE} strokeWidth={1.2} />
      {Array.from({ length: 8 }, (_, k) => <Line key={k} p={[f.right(5, 8 + k * 7.5), f.right(D - 5, 8 + k * 7.5)]} stroke={STROKE} strokeWidth={1} opacity={0.65} />)}
    </Centered>
  );
}

function Cloud() {
  const c: [number, number, number][] = [[-52, 6, 20], [-28, -14, 21], [-2, -26, 19], [24, -22, 24], [48, -4, 20], [44, 14, 18], [14, 20, 22], [-22, 18, 20], [4, -2, 28]];
  const set = (extra: object) => c.map(([x, y, r], k) => <circle key={k} cx={x} cy={y - 24} r={r} {...extra} />);
  return (
    <g data-device="cloud">
      <ellipse cx={0} cy={26} rx={74} ry={12} fill="var(--iso-shadow)" />
      <g>{set({ fill: STROKE, stroke: STROKE, strokeWidth: 8 })}</g>
      <g>{set({ fill: "var(--iso-top)" })}</g>
      <g fill="none" stroke={STROKE} strokeWidth={2} strokeLinecap="round">
        <circle cx={0} cy={-26} r={18} fill={GLASS} /><ellipse cx={0} cy={-26} rx={8} ry={18} /><path d="M-18 -26h36M-15 -35q15 5 30 0M-15 -17q15 5 30 0" />
      </g>
    </g>
  );
}

function Desktop() {
  const W = 78, D = 44, monitor: BoxDims = { x: 24, y: 12, z: 14, w: 50, d: 6, h: 36 }, f = face(monitor), tower: BoxDims = { x: 0, y: 6, z: 0, w: 17, d: 34, h: 48 }, ft = face(tower), kb: BoxDims = { x: 28, y: 28, z: 0, w: 42, d: 12, h: 2.5 };
  return (
    <Centered w={W} d={D} kind="desktop">
      <Shadow w={W} d={D} />
      <Box x={36} y={14} z={0} w={26} d={10} h={14} sw={1.6} />
      <Box {...monitor} sw={2} />
      <Rect f={f.left} i={3} c={3} w={44} h={30} fill={GLASS} stroke={STROKE} strokeWidth={1.4} />
      {[0, 1, 2].map((k) => <Line key={k} p={[f.left(8, 24 - k * 7), f.left(k % 2 ? 30 : 38, 24 - k * 7)]} stroke={STROKE} strokeWidth={2.2} opacity={0.55} />)}
      <Box {...tower} sw={2} />
      <Rect f={ft.left} i={3} c={36} w={11} h={4} fill={GLASS} stroke={STROKE} strokeWidth={1} />
      <Rect f={ft.left} i={3} c={28} w={11} h={4} fill={GLASS} stroke={STROKE} strokeWidth={1} />
      <Dot f={ft.left} i={8.5} c={12} r={2.2} fill="var(--iso-led)" stroke={STROKE} strokeWidth={1} />
      <Box {...kb} sw={1.4} top={GLASS} />
    </Centered>
  );
}

function Mobile() {
  const W = 34, D = 20, b: BoxDims = { x: 6, y: 6, z: 0, w: 22, d: 7, h: 58 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="mobile">
      <Shadow w={W} d={D} grow={6} />
      <Box {...b} sw={2} />
      <Rect f={f.left} i={2} c={6} w={18} h={46} fill={GLASS} stroke={STROKE} strokeWidth={1.2} />
      {[0, 1, 2].map((k) => <Line key={k} p={[f.left(5, 38 - k * 9), f.left(k === 1 ? 12 : 16, 38 - k * 9)]} stroke={STROKE} strokeWidth={2} opacity={0.55} />)}
      <Dot f={f.left} i={11} c={2.4} r={1.4} fill={STROKE} stroke="none" />
      <Dot f={f.left} i={11} c={54.5} r={1} fill="var(--iso-led)" stroke="none" />
    </Centered>
  );
}

function Nas() {
  const W = 54, D = 44, H = 42, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: H }, f = face(b);
  return (
    <Centered w={W} d={D} kind="nas">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2.1} />
      {[0, 1, 2, 3].map((k) => <g key={k}><Rect f={f.left} i={5} c={4 + k * 9.2} w={W - 10} h={7} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.3} /><Line p={[f.left(9, 7.5 + k * 9.2), f.left(W - 18, 7.5 + k * 9.2)]} stroke={STROKE} strokeWidth={1.4} opacity={0.6} /><Dot f={f.left} i={W - 11} c={7.5 + k * 9.2} r={1.5} fill={k < 3 ? "var(--iso-led)" : STROKE} stroke="none" /></g>)}
      {Array.from({ length: 5 }, (_, k) => <Line key={k} p={[f.right(6, 6 + k * 7), f.right(D - 6, 6 + k * 7)]} stroke={STROKE} strokeWidth={0.9} opacity={0.6} />)}
    </Centered>
  );
}

function Modem() {
  const W = 52, D = 38, b: BoxDims = { x: 0, y: 0, z: 0, w: W, d: D, h: 16 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="modem">
      <Shadow w={W} d={D} />
      <Box {...b} sw={2} />
      {Array.from({ length: 6 }, (_, k) => <Line key={k} p={[f.top(8, 7 + k * 4.4), f.top(W - 8, 7 + k * 4.4)]} stroke={STROKE} strokeWidth={1.2} opacity={0.7} />)}
      {[0, 1, 2, 3].map((k) => <Dot key={k} f={f.left} i={8 + k * 8} c={8} r={1.8} fill={k < 3 ? "var(--iso-led)" : STROKE} stroke="none" />)}
      <Rect f={f.right} i={8} c={5} w={14} h={6} fill={GLASS} stroke={STROKE} strokeWidth={1.2} />
      <Line p={[proj(W, D / 2, 8), proj(W + 18, D / 2 + 6, 6), proj(W + 26, D / 2 + 14, 0)]} stroke={STROKE} strokeWidth={3.4} />
    </Centered>
  );
}

function CellTower() {
  const zs = [20, 42, 64, 86], r = (z: number) => 14 - z * 0.092, c = 26;
  const ring = (z: number): P[] => [proj(c - r(z), c - r(z), z), proj(c + r(z), c - r(z), z), proj(c + r(z), c + r(z), z), proj(c - r(z), c + r(z), z), proj(c - r(z), c - r(z), z)];
  return (
    <Centered w={52} d={52} kind="cell">
      <Shadow w={52} d={52} grow={4} />
      {[[-1, -1], [1, -1], [1, 1], [-1, 1]].map(([dx, dy]) => <Line key={`${dx}${dy}`} p={[proj(c + dx * 14, c + dy * 14, 0), proj(c + dx * 4, c + dy * 4, 108)]} stroke={STROKE} strokeWidth={2.2} />)}
      {zs.map((z) => <Line key={z} p={ring(z)} stroke={STROKE} strokeWidth={1.4} opacity={0.8} />)}
      {zs.slice(1).map((z2, i) => { const z1 = zs[i], r1 = r(z1), r2 = r(z2); return <g key={z2}><Line p={[proj(c - r1, c + r1, z1), proj(c + r2, c + r2, z2)]} stroke={STROKE} strokeWidth={1} opacity={0.6} /><Line p={[proj(c + r1, c + r1, z1), proj(c - r2, c + r2, z2)]} stroke={STROKE} strokeWidth={1} opacity={0.6} /></g>; })}
      {[0, 1, 2].map((k) => <Box key={k} x={17 + k * 8} y={20} z={100} w={6} d={10} h={14} sw={1.4} />)}
      <ellipse cx={proj(c, c, 120)[0]} cy={proj(c, c, 120)[1]} rx={3} ry={2.6} fill="var(--iso-led)" stroke={STROKE} strokeWidth={1.2} />
    </Centered>
  );
}

function Cdn() {
  return (
    <g data-device="cdn">
      <g transform="translate(0 -8) scale(0.92)"><Cloud /></g>
      {[-42, 0, 42].map((x) => <g key={x} transform={`translate(${x} 34)`}><Centered w={20} d={20} kind="edge"><Shadow w={20} d={20} grow={4} /><Box x={0} y={0} z={0} w={20} d={20} h={16} sw={1.5} /><Dot f={face({ x: 0, y: 0, z: 0, w: 20, d: 20, h: 16 }).left} i={14} c={8} r={1.4} fill="var(--iso-led)" stroke="none" /></Centered></g>)}
    </g>
  );
}

function Camera() {
  const body: BoxDims = { x: 6, y: 14, z: 36, w: 34, d: 14, h: 14 }, fb = face(body), [lx, ly] = fb.right(7, 7);
  return (
    <Centered w={46} d={40} kind="camera">
      <Shadow w={46} d={40} grow={6} />
      <Box x={14} y={14} z={0} w={10} d={10} h={36} sw={1.8} />
      <Box x={8} y={10} z={0} w={22} d={18} h={3} sw={1.5} />
      <Box {...body} sw={2} />
      <Rect f={fb.left} i={4} c={4} w={22} h={6} fill={GLASS} stroke={STROKE} strokeWidth={1.1} />
      <ellipse cx={lx} cy={ly} rx={6.5} ry={7} fill={GLASS} stroke={STROKE} strokeWidth={1.7} />
      <ellipse cx={lx} cy={ly} rx={2.6} ry={2.8} fill="var(--iso-led)" stroke="none" />
    </Centered>
  );
}

function Sensor() {
  const R = 18, [ax, ay] = proj(R, R, 42), [bx, by] = proj(R, R, 12);
  return (
    <Centered w={R * 2} d={R * 2} kind="sensor">
      <Shadow w={R * 2} d={R * 2} grow={6} />
      <Cyl cx={R} cy={R} z={0} r={R} h={12} />
      <Line p={[[bx, by], [ax, ay]]} stroke={STROKE} strokeWidth={3.4} />
      <ellipse cx={ax} cy={ay} rx={3.4} ry={3} fill="var(--iso-led)" stroke={STROKE} strokeWidth={1.4} />
      {[10, 18].map((r) => <path key={r} d={`M${ax - r},${ay - r * 0.2} A${r},${r} 0 0 1 ${ax + r},${ay - r * 0.2}`} fill="none" stroke={STROKE} strokeWidth={1.4} opacity={0.65} strokeLinecap="round" />)}
    </Centered>
  );
}

function Person() {
  const [hx, hy] = proj(18, 18, 60);
  return (
    <Centered w={36} d={36} kind="user">
      <Shadow w={36} d={36} grow={2} />
      <Cyl cx={18} cy={18} z={0} r={15} h={34} />
      <circle cx={hx} cy={hy} r={10} fill="var(--iso-top)" stroke={STROKE} strokeWidth={1.9} />
      <path d={`M${hx - 6},${hy + 3} Q${hx},${hy + 8} ${hx + 6},${hy + 3}`} fill="none" stroke={STROKE} strokeWidth={1.3} strokeLinecap="round" />
    </Centered>
  );
}

function Usb() {
  const W = 48, D = 22, b: BoxDims = { x: 14, y: 5, z: 0, w: 32, d: 12, h: 8 }, f = face(b);
  return (
    <Centered w={W} d={D} kind="usb">
      <Shadow w={W} d={D} grow={6} />
      <Box x={0} y={7} z={1} w={16} d={8} h={5} top={GLASS} left={GLASS} right={GLASS} sw={1.5} />
      <Box {...b} sw={1.9} />
      <Rect f={f.left} i={5} c={2} w={14} h={4} fill={GLASS} stroke={STROKE} strokeWidth={1} />
      <Dot f={f.top} i={26} c={6} r={1.6} fill="var(--iso-led)" stroke="none" />
    </Centered>
  );
}

function Botnet() {
  const cube = (x: number, y: number, k: number) => <g key={k}><Box x={x} y={y} z={0} w={24} d={24} h={22} sw={1.7} /><Dot f={face({ x, y, z: 0, w: 24, d: 24, h: 22 }).left} i={17} c={16} r={1.8} fill="var(--crit)" stroke="none" /></g>;
  return (
    <Centered w={62} d={62} kind="botnet">
      <Shadow w={62} d={62} />
      {[[0, 0], [38, 0], [19, 38]].map(([x, y], k) => cube(x, y, k))}
    </Centered>
  );
}

export type IsoKind = "laptop" | "router" | "ap" | "switch" | "rack" | "tower" | "mail" | "printer" | "rogue" | "cloud" | "firewall" | "database" | "payment" | "phone" | "containers" | "cabinet" | "vpn" | "proxy" | "bastion" | "lb" | "ids" | "backup" | "desktop" | "mobile" | "nas" | "modem" | "cell" | "cdn" | "api" | "honeypot" | "camera" | "sensor" | "user" | "usb" | "botnet" | "attacker";
/** Every device kind the app knows by name, mapped to the drawing that stands for it. */
const ALIAS: Record<string, IsoKind> = {
  endpoint: "laptop", laptop: "laptop", router: "router", wifi: "ap", switch: "switch", dns: "rack", rack: "rack", dc: "rack", server: "rack", hypervisor: "rack", web: "tower", tower: "tower", mail: "mail",
  internet: "cloud", cloud: "cloud", printer: "printer", iot: "rogue", rogue: "rogue", firewall: "firewall", database: "database", payment: "payment", voip: "phone", container: "containers", ot: "cabinet",
  vpn: "vpn", proxy: "proxy", bastion: "bastion", lb: "lb", ids: "ids", siem: "ids", backup: "backup",
  desktop: "desktop", pc: "desktop", mobile: "mobile", smartphone: "mobile", nas: "nas", modem: "modem", cpe: "modem", cell: "cell", cdn: "cdn", api: "api", honeypot: "honeypot", camera: "camera", cctv: "camera", sensor: "sensor", user: "user", person: "user", usb: "usb", botnet: "botnet", attacker: "attacker",
};

/** One device. Memoised: its drawing never changes, only where the stage puts it, so a moving camera does not redraw it. */
export const IsoDevice = memo(function IsoDevice({ kind, led = "off" }: { kind: string; led?: "off" | "ok" | "bad" }) {
  const k = ALIAS[kind] ?? "tower";
  const ledColor = led === "bad" ? "var(--crit)" : led === "ok" ? "var(--low)" : "var(--brand)";
  return (
    <g style={{ ["--iso-led" as string]: ledColor }}>
      {k === "laptop" && <Laptop />}{k === "router" && <Router />}{k === "ap" && <Router antennas={3} />}{k === "switch" && <Switch />}{k === "rack" && <Rack />}
      {k === "tower" && <Tower />}{k === "mail" && <Tower mail />}{k === "printer" && <Printer />}{k === "rogue" && <Rogue />}{k === "cloud" && <Cloud />}
      {k === "firewall" && <Firewall />}{k === "database" && <Database />}{k === "payment" && <Payment />}{k === "phone" && <Phone />}{k === "containers" && <Containers />}{k === "cabinet" && <Cabinet />}
      {k === "vpn" && <Appliance icon="lock" />}{k === "proxy" && <Appliance icon="shield" />}{k === "bastion" && <Appliance icon="lock" crenel />}{k === "lb" && <Appliance icon="arrows" />}{k === "ids" && <Appliance icon="eye" />}{k === "backup" && <Appliance icon="disk" />}
      {k === "desktop" && <Desktop />}{k === "mobile" && <Mobile />}{k === "nas" && <Nas />}{k === "modem" && <Modem />}{k === "cell" && <CellTower />}{k === "cdn" && <Cdn />}{k === "api" && <Appliance icon="braces" />}{k === "honeypot" && <Appliance icon="hex" />}
      {k === "camera" && <Camera />}{k === "sensor" && <Sensor />}{k === "user" && <Person />}{k === "usb" && <Usb />}{k === "botnet" && <Botnet />}{k === "attacker" && <Laptop hostile />}
    </g>
  );
});

/** How tall each drawing stands above its footprint, so a tag, a label or a crop can clear it. */
export const DEVICE_TOP: Record<IsoKind, number> = { laptop: 70, router: 66, ap: 66, switch: 40, rack: 62, tower: 112, mail: 112, printer: 54, rogue: 64, cloud: 70, firewall: 58, database: 80, payment: 40, phone: 36, containers: 70, cabinet: 92, vpn: 52, proxy: 52, bastion: 62, lb: 52, ids: 52, backup: 52, desktop: 66, mobile: 66, nas: 54, modem: 36, cell: 128, cdn: 80, api: 52, honeypot: 52, camera: 66, sensor: 62, user: 72, usb: 28, botnet: 66, attacker: 70 };
/** How wide a picture each drawing needs. Narrow things (a phone, a person, a USB stick) fill their tile instead of floating small in it. */
const DEVICE_WIDTH: Partial<Record<IsoKind, number>> = { mobile: 64, user: 84, usb: 84, sensor: 96, camera: 108, modem: 130, cell: 110, desktop: 150, botnet: 150 };
export const isoKind = (kind: string): IsoKind => ALIAS[kind] ?? "tower";
export const deviceTop = (kind: string) => DEVICE_TOP[isoKind(kind)];

/**
 * The best drawing for a device given what it is called. The app's own device kinds are coarse (every computer is an "endpoint", every hostile party is "internet"),
 * and the name usually says more: a "Staff PC" is a desktop, "Students" are people, a "Botnet" is a cluster of infected machines. Falls back to the kind itself.
 */
export function isoKindFor(kind: string, label = ""): string {
  const l = label.toLowerCase();
  if (kind === "internet" && /\b(attacker|hacker|adversary|scanner)\b/.test(l)) return "attacker";
  if ((kind === "internet" || kind === "endpoint") && /\bbots?(net)?s?\b/.test(l)) return "botnet";
  if (kind === "endpoint") {
    if (/phone|mobile/.test(l)) return "mobile";
    if (/student|customer|\busers?\b|people|employee(?!.*pc)/.test(l) && !/\bpc\b|laptop/.test(l)) return "user";
    if (/\bpc\b|desktop|workstation|staff|admin/.test(l)) return "desktop";
    return "laptop";
  }
  if (kind === "iot" && /camera|cctv/.test(l)) return "camera";
  if (kind === "iot" && /sensor|thermostat|meter/.test(l)) return "sensor";
  if ((kind === "server" || kind === "backup") && /\bnas\b|file (server|share)/.test(l)) return "nas";
  if (kind === "router" && /modem|\bcpe\b|\bont\b/.test(l)) return "modem";
  if (/api gateway/.test(l)) return "api";
  if (/honeypot|decoy/.test(l)) return "honeypot";
  if (/\bcdn\b|edge cache/.test(l)) return "cdn";
  if (/\busb\b/.test(l)) return "usb";
  return kind;
}

/** A device on its own as a small picture: for tiles, headers and anywhere a flat icon would otherwise say "some kind of box". */
export function IsoIcon({ kind, size = 72, led = "off", className }: { kind: string; size?: number; led?: "off" | "ok" | "bad"; className?: string }) {
  const top = deviceTop(kind) + 8, h = top + 38, w = DEVICE_WIDTH[isoKind(kind)] ?? 170;
  return (
    <svg viewBox={`${-w / 2} ${-top} ${w} ${h}`} width={Math.min(size * 1.15, size * (w / h))} height={size} className={`iso-stage shrink-0 ${className ?? ""}`} role="img" aria-label={kind}>
      <IsoDevice kind={kind} led={led} />
    </svg>
  );
}
