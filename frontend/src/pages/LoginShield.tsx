import { useEffect, useRef } from 'react';

// Front rim traced in login.webp coordinates, from crown to tip and back.
const left = 'M600 118 Q592 116 582 126 C520 185 447 215 393 237 Q362 247 363 299 C367 551 427 656 580 790 Q588 798 592 796';
const right = 'M592 796 Q596 796 601 791 C774 634 814 510 818 265 Q821 228 798 222 C746 206 677 180 616 128 Q609 118 600 118';
const face = new Path2D(left + right.replace('M', 'L') + ' Z');

function drawShield(ctx: CanvasRenderingContext2D, texture: HTMLImageElement, angle: number) {
  // Orthographic projection about the vertical axis. Both faces carry the same emblem.
  const width = Math.abs(Math.cos(angle)) * 1.18;
  const depth = Math.sin(angle) * Math.sign(Math.cos(angle)) * 110;
  ctx.clearRect(0, 0, 720, 780);
  ctx.save();
  ctx.translate(360, -60);
  const rim = new Path2D(depth > 0 ? left : right);
  const glass = ctx.createLinearGradient(0, 115, 0, 796);
  for (const [offset, color] of [
    [0, '#80ffd4'], [.15, '#008451'], [.21, '#bdfff1'], [.24, '#008652'],
    [.28, '#00271d'], [.42, '#01aa67'], [.49, '#afffee'], [.54, '#00ee8e'],
    [.62, '#00392a'], [.78, '#00ce76'], [.9, '#004b32'], [1, '#83ffcc'],
  ] as const) glass.addColorStop(offset, color);

  // Sweep the visible half of the rim between the rear and front planes.
  const project = (z: number) => new DOMMatrix([width, 0, 0, 1, z * depth - width * 592, 0]);
  const side = new Path2D();
  const slices = Math.ceil(Math.abs(depth) / 3);
  for (let i = 0; i < slices; i++) side.addPath(rim, project(i / slices - .5));
  ctx.lineWidth = 4;
  ctx.strokeStyle = glass;
  ctx.stroke(side);
  for (const z of [-.5, -.35, .22, .45]) {
    const edge = new Path2D();
    edge.addPath(rim, project(z));
    ctx.lineWidth = z === -.5 ? 3 : 1.5;
    ctx.strokeStyle = '#abffe1bb';
    ctx.stroke(edge);
  }

  if (width > .001) {
    const front = new Path2D();
    front.addPath(face, project(.5));
    ctx.save();
    ctx.clip(front);
    ctx.translate(depth / 2 - width * 592, 0);
    ctx.scale(width, 1);
    ctx.drawImage(texture, 0, 0);
    const shine = 590 + Math.sin(2 * angle) * 360;
    const light = ctx.createLinearGradient(shine - 110, 0, shine + 110, 45);
    light.addColorStop(0, '#baffed00');
    light.addColorStop(.5, '#baffed26');
    light.addColorStop(1, '#baffed00');
    ctx.fillStyle = light;
    ctx.fillRect(350, 110, 480, 700);
    ctx.restore();
    ctx.strokeStyle = '#8effd8';
    ctx.lineWidth = 3;
    ctx.stroke(front);
  }
  ctx.restore();
}

export function LoginShield() {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const element = canvas.current;
    const ctx = element?.getContext('2d');
    if (!element || !ctx) return;
    const stage = element.parentElement!;
    const motion = matchMedia('(min-width: 761px) and (prefers-reduced-motion: no-preference)');
    const texture = new Image();
    const platform = new Image();
    let frame = 0;
    let start = 0;
    let last = 0;
    const animate = (now: number) => {
      if (!start) start = now;
      if (now - last >= 1000 / 32) {
        drawShield(ctx, texture, .56 + (now - start) * Math.PI / 7000);
        last = now;
        stage.hidden = false;
      }
      frame = requestAnimationFrame(animate);
    };
    function update() {
      cancelAnimationFrame(frame);
      stage.hidden = true;
      if (!motion.matches || document.hidden) return;
      if (!texture.src) {
        texture.src = '/brand/login.webp';
        platform.src = '/brand/login-platform.webp';
      }
      if (texture.naturalWidth && platform.naturalWidth) frame = requestAnimationFrame(animate);
    }
    texture.onload = platform.onload = update;
    motion.addEventListener('change', update);
    document.addEventListener('visibilitychange', update);
    update();
    return () => {
      texture.onload = platform.onload = null;
      motion.removeEventListener('change', update);
      document.removeEventListener('visibilitychange', update);
      cancelAnimationFrame(frame);
    };
  }, []);

  return (
    <div className="dlp-login-scene" aria-hidden>
      <div className="dlp-login-stage" hidden>
        <canvas ref={canvas} width="720" height="780" />
      </div>
    </div>
  );
}
