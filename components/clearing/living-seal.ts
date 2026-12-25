// SPDX-License-Identifier: Apache-2.0
/**
 * The seal of a web address as a thing of foil thread, turning in the light.
 * It is the same seal as on the badge: lib/clearing/seal.ts decides its shape,
 * and this only gives it a front, a back and a light. When an order does not
 * clear, the threads come apart. Decoration only: the words beside it always
 * say what happened.
 */
import { sealShape } from '@/lib/clearing/seal';

/** Where the seal stands. x and y go from -1 to 1 across the canvas; at scale 1 it touches the shorter side. */
export interface Pose { x: number; y: number; scale: number; tiltX: number; tiltY: number }
/** `whole` goes from 1, the seal as it should be, to 0, all apart. */
export interface SealState { address?: string; whole?: number; pose?: Partial<Pose> }
export interface LivingSealHandle { set(next: SealState): void; stop(): void }

const VERTEX = `#version 300 es
precision highp float;
uniform vec4 uA0, uA1, uB0, uB1, uPose;
uniform vec2 uCount, uTilt;
uniform float uMorph, uWhole, uDrawn, uTime, uAspect;
out vec4 vInk;
const float PI = 3.14159265;
float chance(float n) { return fract(sin(n * 127.1) * 43758.5453); }
mat3 turnX(float a) { float c = cos(a), s = sin(a); return mat3(1, 0, 0, 0, c, s, 0, -s, c); }
mat3 turnY(float a) { float c = cos(a), s = sin(a); return mat3(c, 0, -s, 0, 1, 0, s, 0, c); }
mat3 turnZ(float a) { float c = cos(a), s = sin(a); return mat3(c, s, 0, -s, c, 0, 0, 0, 1); }

// The line of lib/clearing/seal.ts, bent over the front (face 1) or the back (face -1) of a ring.
vec3 thread(float angle, float depth, float face, vec4 a, vec4 b) {
  float petals = a.x, inner = a.y, deep = a.z, fine = a.w, lean = b.x, hole = b.y;
  float size = (1. - depth * (1. - hole)) / (1. + deep + fine);
  float turn = b.z * face * depth * 4. * PI / petals;
  float wave = cos(petals * angle + lean + turn * petals * .5);
  float radius = size * (1. + deep * wave + fine * cos(inner * angle - turn * petals));
  float height = face * .3 * sin(PI * depth) * (1. + .6 * deep * wave) + .1 * deep * wave * (1. - depth);
  return vec3(radius * cos(angle), radius * sin(angle), height);
}
vec3 place(float angle, float depth, float face, float line, float ribbon, float apart) {
  float along = smoothstep(0., 1., clamp(uMorph * 1.6 - depth * .6, 0., 1.));
  vec3 p = mix(thread(angle, depth, face, uA0, uA1), thread(angle, depth, face, uB0, uB1), along);
  if (apart > 0.) {
    float u = chance(ribbon + 3.), v = chance(ribbon + 7.), w = chance(ribbon + 11.), t = uTime * .3, loose = chance(line) - .5;
    p = turnX(apart * ((u - .5) * 2.5 + loose * .22 + .12 * sin(t + u * 6.))) * turnY(apart * ((v - .5) * 2.5 + loose * .16 + .12 * cos(t + v * 6.))) * p;
    p *= 1. + apart * (w - .4) * .6;
    p += apart * (.16 * vec3(u - .5, v - .5, w - .5) + .05 * vec3(sin(angle * 3. + u * 20. + t), cos(angle * 2. + v * 20. - t), sin(angle * 4. + w * 9.)));
  }
  return p;
}
void main() {
  float line = float(gl_InstanceID), half_ = uCount.x * .5;
  float face = line < half_ ? 1. : -1., own = mod(line, half_);
  float depth = (own + .5) / half_, angle = float(gl_VertexID) / uCount.y * 2. * PI;
  float ribbon = floor(depth * 9.) + (face > 0. ? 0. : 40.);
  float apart = clamp((1. - uWhole) * 1.5 - chance(ribbon + 1.) * .5, 0., 1.);
  apart = apart * apart * (3. - 2. * apart);
  float step_ = .004;
  vec3 p = place(angle, depth, face, line, ribbon, apart);
  vec3 ahead = place(angle + step_, depth, face, line, ribbon, apart), inward = place(angle, depth + step_, face, line, ribbon, apart);
  mat3 turned = turnX(uTilt.x) * turnY(uTilt.y) * turnZ(uTime * .05);
  p = turned * p;
  vec3 tangent = normalize(turned * ahead - p), across = normalize(turned * inward - p), normal = normalize(cross(tangent, across));
  const float eye = 3.4;
  vec3 view = normalize(vec3(0., 0., eye) - p), light = normalize(vec3(sin(uTime * .35) * 1.6, 1.2 + .5 * cos(uTime * .27), 1.6));
  float toLight = dot(tangent, light), toHalf = dot(tangent, normalize(light + view)), edge = sqrt(max(0., 1. - toHalf * toHalf));
  float soft = sqrt(max(0., 1. - toLight * toLight)), sheen = pow(edge, 14.), glint = pow(edge, 90.);
  // Ink that changes color as it turns, like the numeral on a banknote: green from the front, then gold, then copper.
  float facing = abs(dot(normal, view)) + .16 * sin(uTime * .2 + angle * 2.);
  vec3 ink = mix(vec3(.92, .36, .34), vec3(1., .74, .32), smoothstep(.02, .32, facing));
  ink = mix(ink, vec3(.05, .62, .40), smoothstep(.30, .62, facing));
  ink = mix(ink, vec3(.03, .38, .45), smoothstep(.72, 1.05, facing));
  vec3 torn = mix(vec3(.86, .09, .05), vec3(1., .36, .17), sheen);
  ink = mix(ink, torn, clamp(apart * 1.4, 0., 1.));
  vec3 color = ink * (.1 + .3 * soft + .9 * sheen) + mix(ink, vec3(1., .97, .88), .6 - .35 * apart) * glint * 1.5;
  float alpha = mix(.16, .62, smoothstep(-1.1, .9, p.z));
  // On the first view the lines are engraved one after the other.
  if (float(gl_VertexID) / uCount.y > clamp(uDrawn * 1.8 - depth * .8, 0., 1.)) alpha = 0.;
  vInk = vec4(color * alpha, alpha * .55);
  float w = eye - p.z, zoom = uPose.z * eye;
  gl_Position = vec4(p.x * zoom / max(uAspect, 1.) + uPose.x * w, p.y * zoom * min(uAspect, 1.) + uPose.y * w, 0., w);
}`;
const FRAGMENT = `#version 300 es
precision mediump float;
in vec4 vInk;
out vec4 color;
void main() { color = vInk; }`;

const NAMES = ['uA0', 'uA1', 'uB0', 'uB1', 'uPose', 'uCount', 'uTilt', 'uMorph', 'uWhole', 'uDrawn', 'uTime', 'uAspect'] as const;
type Uniforms = Record<(typeof NAMES)[number], WebGLUniformLocation | null>;

function program(gl: WebGL2RenderingContext): Uniforms | null {
  const made = gl.createProgram();
  for (const [kind, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
    const shader = gl.createShader(kind);
    if (!shader) return null;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(made, shader);
  }
  gl.linkProgram(made);
  if (!gl.getProgramParameter(made, gl.LINK_STATUS)) return null;
  gl.useProgram(made);
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
  gl.clearColor(0, 0, 0, 0);
  return Object.fromEntries(NAMES.map((name) => [name, gl.getUniformLocation(made, name)])) as Uniforms;
}

const between = (low: number, value: number, high: number) => Math.min(high, Math.max(low, value));
const ease = (t: number) => t * t * (3 - 2 * t);

/** Starts the seal on a canvas. Null when this browser cannot draw it, so the caller can show the flat one. */
export function startLivingSeal(canvas: HTMLCanvasElement, first: { address: string; whole?: number; pose: Pose }): LivingSealHandle | null {
  const gl = canvas.getContext('webgl2', { antialias: true, alpha: true, premultipliedAlpha: true, powerPreference: 'high-performance' });
  let at = gl && program(gl);
  if (!gl || !at) return null;

  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
  const goal: Pose = { ...first.pose };
  const pose: Pose = { ...first.pose };
  const pointer = { x: 0, y: 0, nowX: 0, nowY: 0 };
  let [from, to, wanted] = [first.address, first.address, first.address];
  let wholeGoal = first.whole ?? 1;
  let [morph, whole, speed, drawn, clock, last] = [1, wholeGoal, 0, still.matches ? 1 : 0, 3, 0];
  let [frame, seen, quality, slow, counted] = [0, false, 1, 0, 0];

  const give = (name: 'uA0' | 'uB0', next: 'uA1' | 'uB1', address: string) => {
    const s = sealShape(address);
    gl.uniform4f(at![name], s.petals, s.inner, s.deep, s.fine);
    gl.uniform4f(at![next], s.lean, s.hole, s.twist, 0);
  };
  const size = () => {
    const density = Math.min(window.devicePixelRatio || 1, 2) * (quality < 0.7 ? 0.75 : 1);
    const [w, h] = [Math.round(canvas.clientWidth * density), Math.round(canvas.clientHeight * density)];
    if (w && h && (canvas.width !== w || canvas.height !== h)) { canvas.width = w; canvas.height = h; gl.viewport(0, 0, w, h); }
  };
  const draw = () => {
    size();
    if (!at || !canvas.width) return;
    give('uA0', 'uA1', from); give('uB0', 'uB1', to);
    const across = Math.min(canvas.width, canvas.height) * pose.scale; // The seal's width in dots decides how many lines it can carry.
    const lines = 2 * Math.round(between(48, across * 0.15 * quality, 220));
    const points = Math.round(between(320, across * 0.75 * quality, 960));
    gl.uniform4f(at.uPose, pose.x, pose.y, pose.scale, 0);
    gl.uniform2f(at.uTilt, pose.tiltX + pointer.nowY * 0.22, pose.tiltY + pointer.nowX * 0.32);
    gl.uniform2f(at.uCount, lines, points);
    gl.uniform1f(at.uMorph, ease(morph));
    gl.uniform1f(at.uWhole, whole);
    gl.uniform1f(at.uDrawn, drawn);
    gl.uniform1f(at.uTime, clock);
    gl.uniform1f(at.uAspect, canvas.width / canvas.height);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArraysInstanced(gl.LINE_LOOP, 0, points, lines);
  };
  const tick = (now: number) => {
    frame = 0;
    const passed = last ? (now - last) / 1000 : 0.016;
    const step = Math.min(passed, 0.05);
    last = now;
    clock += step;
    drawn = Math.min(1, drawn + step / 2.4);
    if (morph >= 1 && wanted !== to) { from = to; to = wanted; morph = 0; }
    morph = Math.min(1, morph + step / 0.7);
    // Apart at once, back together more slowly.
    const healing = wholeGoal > whole;
    speed += ((wholeGoal - whole) * (healing ? 34 : 60) - speed * (healing ? 9 : 14)) * step;
    whole = between(0, whole + speed * step, 1);
    const follow = 1 - Math.exp(-step * 5);
    for (const key of ['x', 'y', 'scale', 'tiltX', 'tiltY'] as const) pose[key] += (goal[key] - pose[key]) * follow;
    pointer.nowX += (pointer.x - pointer.nowX) * follow; pointer.nowY += (pointer.y - pointer.nowY) * follow;
    draw();
    // A slow machine gets fewer lines, not fewer frames.
    counted += 1; slow += passed > 0.024 ? 1 : 0;
    if (counted >= 45) { if (slow > 25 && quality > 0.45) quality *= 0.75; counted = 0; slow = 0; }
    next();
  };
  const next = () => { if (!frame && seen && !still.matches && !document.hidden) frame = requestAnimationFrame(tick); };
  const settle = () => { // Without motion: straight to the end, one picture.
    if (!still.matches) { last = 0; next(); return; }
    from = to = wanted; morph = 1; whole = wholeGoal; drawn = 1; Object.assign(pose, goal); draw();
  };

  const move = (event: PointerEvent) => { if (event.pointerType === 'mouse') { pointer.x = event.clientX / window.innerWidth * 2 - 1; pointer.y = event.clientY / window.innerHeight * 2 - 1; } };
  const watch = new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; if (seen) settle(); });
  const resized = new ResizeObserver(() => { if (still.matches) draw(); });
  const lost = (event: Event) => { event.preventDefault(); at = null; };
  const back = () => { at = program(gl); settle(); };
  watch.observe(canvas); resized.observe(canvas);
  window.addEventListener('pointermove', move, { passive: true });
  document.addEventListener('visibilitychange', settle);
  still.addEventListener('change', settle);
  canvas.addEventListener('webglcontextlost', lost);
  canvas.addEventListener('webglcontextrestored', back);

  return {
    set(nextState) {
      if (nextState.address) wanted = nextState.address;
      if (nextState.whole !== undefined) wholeGoal = nextState.whole;
      Object.assign(goal, nextState.pose);
      if (still.matches) settle();
    },
    stop() {
      cancelAnimationFrame(frame); seen = false;
      watch.disconnect(); resized.disconnect();
      window.removeEventListener('pointermove', move);
      document.removeEventListener('visibilitychange', settle);
      still.removeEventListener('change', settle);
      canvas.removeEventListener('webglcontextlost', lost);
      canvas.removeEventListener('webglcontextrestored', back);
    },
  };
}
