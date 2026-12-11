import { useEffect, useRef } from "react";

const CONNECT_DIST = 140;
const MOUSE_RADIUS = 200;
const MAX_PARTICLES = 130;

export default function AetherBackground() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;

    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    const reducedMotion =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let particles = [];
    let rafId = null;
    let isTabVisible = document.visibilityState !== "hidden";

    const mouse = { x: null, y: null };

    function createParticles(w, h) {
      const count = Math.min(MAX_PARTICLES, Math.floor((w * h) / 10000));
      const list = [];
      for (let i = 0; i < count; i += 1) {
        list.push({
          x: Math.random() * w,
          y: Math.random() * h,
          vx: (Math.random() - 0.5) * 0.4,
          vy: (Math.random() - 0.5) * 0.4,
          r: 1 + Math.random() * 1.2,
        });
      }
      return list;
    }

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);

      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      particles = createParticles(width, height);
      if (reducedMotion) {
        drawFrame(false);
      }
    }

    function drawFrame(advance) {
      if (width === 0 || height === 0) return;

      ctx.clearRect(0, 0, width, height);

      if (advance) {
        for (let i = 0; i < particles.length; i += 1) {
          const p = particles[i];

          if (mouse.x !== null && mouse.y !== null) {
            const dx = p.x - mouse.x;
            const dy = p.y - mouse.y;
            const dist = Math.hypot(dx, dy);
            if (dist > 0 && dist < MOUSE_RADIUS) {
              const push = ((MOUSE_RADIUS - dist) / MOUSE_RADIUS) * 0.9;
              p.x += (dx / dist) * push;
              p.y += (dy / dist) * push;
            }
          }

          p.x += p.vx;
          p.y += p.vy;

          if (p.x < 0) {
            p.x = 0;
            p.vx = Math.abs(p.vx);
          } else if (p.x > width) {
            p.x = width;
            p.vx = -Math.abs(p.vx);
          }

          if (p.y < 0) {
            p.y = 0;
            p.vy = Math.abs(p.vy);
          } else if (p.y > height) {
            p.y = height;
            p.vy = -Math.abs(p.vy);
          }
        }
      }

      // Connecting lines
      ctx.lineWidth = 1;
      for (let i = 0; i < particles.length; i += 1) {
        const a = particles[i];
        const aNearMouse =
          mouse.x !== null &&
          mouse.y !== null &&
          Math.hypot(a.x - mouse.x, a.y - mouse.y) < MOUSE_RADIUS;

        for (let j = i + 1; j < particles.length; j += 1) {
          const b = particles[j];
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist >= CONNECT_DIST) continue;

          const alpha = (1 - dist / CONNECT_DIST) * 0.5;
          const bNearMouse =
            mouse.x !== null &&
            mouse.y !== null &&
            Math.hypot(b.x - mouse.x, b.y - mouse.y) < MOUSE_RADIUS;

          ctx.strokeStyle =
            aNearMouse || bNearMouse
              ? `rgba(255, 255, 255, ${alpha.toFixed(4)})`
              : `rgba(200, 150, 255, ${alpha.toFixed(4)})`;

          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }

      // Particles
      ctx.fillStyle = "rgba(191, 128, 255, 0.8)";
      for (let i = 0; i < particles.length; i += 1) {
        const p = particles[i];
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function loop() {
      if (!isTabVisible || reducedMotion) {
        rafId = null;
        return;
      }
      drawFrame(true);
      rafId = requestAnimationFrame(loop);
    }

    function startLoop() {
      if (reducedMotion || !isTabVisible || rafId !== null) {
        return;
      }
      rafId = requestAnimationFrame(loop);
    }

    function stopLoop() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function handleMouseMove(e) {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    }

    function handleMouseOut(e) {
      if (!e.relatedTarget) {
        mouse.x = null;
        mouse.y = null;
      }
    }

    function handleVisibilityChange() {
      isTabVisible = document.visibilityState !== "hidden";
      if (isTabVisible) {
        startLoop();
      } else {
        stopLoop();
      }
    }

    window.addEventListener("resize", resize);
    window.addEventListener("mousemove", handleMouseMove);
    window.addEventListener("mouseout", handleMouseOut);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    resize();
    if (reducedMotion) {
      drawFrame(false);
    } else {
      startLoop();
    }

    return () => {
      stopLoop();
      window.removeEventListener("resize", resize);
      window.removeEventListener("mousemove", handleMouseMove);
      window.removeEventListener("mouseout", handleMouseOut);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="aether"
      aria-hidden="true"
      style={{
        position: "fixed",
        inset: 0,
        width: "100vw",
        height: "100vh",
        pointerEvents: "none",
        zIndex: 0,
      }}
    />
  );
}
