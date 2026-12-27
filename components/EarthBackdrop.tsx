"use client";

import { useEffect, useRef, useState } from "react";

const LANDMASSES: Array<Array<[number, number]>> = [
  [
    [-168, 70], [-151, 72], [-137, 68], [-130, 59], [-124, 51], [-127, 43], [-120, 34],
    [-111, 29], [-105, 23], [-97, 18], [-91, 18], [-86, 22], [-82, 25], [-80, 32],
    [-74, 40], [-67, 45], [-60, 52], [-66, 58], [-80, 55], [-91, 59], [-104, 60],
    [-113, 66], [-130, 70], [-146, 73],
  ],
  [
    [-81, 12], [-72, 10], [-64, 7], [-58, 2], [-51, -3], [-46, -9], [-51, -17],
    [-54, -26], [-59, -36], [-67, -53], [-73, -47], [-76, -34], [-78, -19], [-80, -5],
  ],
  [
    [-11, 36], [-8, 44], [-1, 50], [8, 55], [17, 57], [26, 62], [37, 68], [51, 70],
    [67, 72], [82, 73], [98, 70], [113, 66], [129, 58], [144, 53], [155, 48],
    [151, 40], [141, 36], [132, 34], [124, 28], [120, 22], [111, 17], [106, 9],
    [100, 3], [106, -4], [116, -7], [129, -5], [137, -2], [144, -7], [137, -15],
    [128, -17], [119, -13], [112, -9], [105, -8], [99, -1], [94, 7], [84, 8],
    [77, 8], [71, 19], [62, 23], [55, 27], [49, 30], [42, 37], [34, 39],
    [27, 36], [20, 33], [13, 37], [6, 36], [0, 39], [-6, 36],
  ],
  [
    [-17, 36], [-6, 37], [8, 36], [19, 32], [29, 30], [34, 22], [42, 12], [50, 11],
    [44, 2], [42, -10], [34, -19], [28, -31], [18, -35], [11, -26], [4, -20],
    [-2, -7], [-8, 4], [-12, 15], [-17, 23],
  ],
  [
    [-53, 60], [-45, 62], [-38, 71], [-42, 81], [-51, 83], [-59, 78], [-64, 71],
  ],
  [
    [113, -11], [124, -10], [134, -13], [145, -17], [153, -26], [150, -36],
    [141, -39], [131, -35], [120, -33], [114, -24],
  ],
  [
    [47, -13], [50, -16], [49, -24], [45, -26], [43, -20],
  ],
  [
    [130, 32], [137, 35], [142, 41], [145, 44], [141, 37],
  ],
];

function projectPoint(
  longitude: number,
  latitude: number,
  rotation: number,
  tilt: number,
  centerX: number,
  centerY: number,
  radius: number,
) {
  const lon = ((longitude + rotation) * Math.PI) / 180;
  const lat = (latitude * Math.PI) / 180;
  const x = Math.cos(lat) * Math.sin(lon);
  const y = Math.sin(lat);
  const z = Math.cos(lat) * Math.cos(lon);
  const tiltedY = y * Math.cos(tilt) - z * Math.sin(tilt);
  const depth = y * Math.sin(tilt) + z * Math.cos(tilt);

  return {
    x: centerX + x * radius,
    y: centerY - tiltedY * radius,
    depth,
  };
}

export default function EarthBackdrop() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [canvasReady, setCanvasReady] = useState<boolean | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext("2d", { alpha: true });
    if (!canvas || !context) {
      setCanvasReady(false);
      return;
    }
    setCanvasReady(true);

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const pointer = { x: 0, y: 0 };
    let width = 0;
    let height = 0;
    let frame: number | null = null;
    let lastTime = 0;
    let rotation = -26;
    let smoothPointerX = 0;
    let smoothPointerY = 0;
    let pageVisible = document.visibilityState === "visible";

    const schedule = () => {
      if (pageVisible && frame === null) frame = requestAnimationFrame(draw);
    };

    const resize = () => {
      const bounds = canvas.getBoundingClientRect();
      const ratio = Math.min(window.devicePixelRatio || 1, window.innerWidth < 700 ? 1.1 : 1.4);
      width = bounds.width;
      height = bounds.height;
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      schedule();
    };

    const handlePointerMove = (event: PointerEvent) => {
      pointer.x = (event.clientX / window.innerWidth - 0.5) * 2;
      pointer.y = (event.clientY / window.innerHeight - 0.5) * 2;
      if (reducedMotion.matches) schedule();
    };

    const handleVisibilityChange = () => {
      pageVisible = document.visibilityState === "visible";
      if (!pageVisible && frame !== null) {
        cancelAnimationFrame(frame);
        frame = null;
      } else {
        lastTime = 0;
        schedule();
      }
    };

    const handleMotionChange = () => {
      if (frame !== null) {
        cancelAnimationFrame(frame);
        frame = null;
      }
      schedule();
    };

    const drawCurve = (
      pointAt: (progress: number) => [number, number],
      centerX: number,
      centerY: number,
      radius: number,
      tilt: number,
    ) => {
      context.beginPath();
      let drawing = false;
      for (let index = 0; index <= 120; index += 1) {
        const [longitude, latitude] = pointAt(index / 120);
        const point = projectPoint(longitude, latitude, rotation, tilt, centerX, centerY, radius);
        if (point.depth <= 0.015) {
          drawing = false;
          continue;
        }
        if (!drawing) {
          context.moveTo(point.x, point.y);
          drawing = true;
        } else {
          context.lineTo(point.x, point.y);
        }
      }
      context.stroke();
    };

    const draw = (time: number) => {
      frame = null;
      const delta = Math.min(time - (lastTime || time), 50);
      lastTime = time;
      context.clearRect(0, 0, width, height);

      if (!width || !height) {
        if (!reducedMotion.matches) schedule();
        return;
      }

      const scrollProgress = Math.min(window.scrollY / Math.max(window.innerHeight * 5, 1), 1);
      const mobile = width < 700;
      const baseRadius = Math.min(width * (mobile ? 0.48 : 0.37), height * (mobile ? 0.245 : 0.44));
      const radius = baseRadius * (1 - scrollProgress * 0.08);
      const centerX = width * (mobile ? 0.73 : 0.77) + smoothPointerX * width * 0.015;
      const centerY = height * (mobile ? 0.39 : 0.47) + smoothPointerY * height * 0.014;
      const tilt = -0.19 + smoothPointerY * 0.035;

      if (!reducedMotion.matches && pageVisible) {
        rotation += delta * 0.0032;
      }
      smoothPointerX += (pointer.x - smoothPointerX) * 0.035;
      smoothPointerY += (pointer.y - smoothPointerY) * 0.035;

      const atmosphere = context.createRadialGradient(
        centerX - radius * 0.12,
        centerY - radius * 0.12,
        radius * 0.62,
        centerX,
        centerY,
        radius * 1.45,
      );
      atmosphere.addColorStop(0, "rgba(109, 190, 205, 0)");
      atmosphere.addColorStop(0.74, "rgba(107, 189, 204, 0.04)");
      atmosphere.addColorStop(0.9, "rgba(124, 204, 217, 0.25)");
      atmosphere.addColorStop(1, "rgba(124, 204, 217, 0)");
      context.fillStyle = atmosphere;
      context.beginPath();
      context.arc(centerX, centerY, radius * 1.45, 0, Math.PI * 2);
      context.fill();

      const ocean = context.createRadialGradient(
        centerX - radius * 0.4,
        centerY - radius * 0.48,
        radius * 0.08,
        centerX + radius * 0.12,
        centerY + radius * 0.1,
        radius * 1.05,
      );
      ocean.addColorStop(0, "#94ced0");
      ocean.addColorStop(0.32, "#559eb0");
      ocean.addColorStop(0.72, "#326f89");
      ocean.addColorStop(1, "#1e4b67");
      context.save();
      context.shadowColor = "rgba(42, 116, 140, 0.22)";
      context.shadowBlur = radius * 0.13;
      context.fillStyle = ocean;
      context.beginPath();
      context.arc(centerX, centerY, radius, 0, Math.PI * 2);
      context.fill();
      context.restore();

      context.save();
      context.beginPath();
      context.arc(centerX, centerY, radius * 0.996, 0, Math.PI * 2);
      context.clip();

      const landGradient = context.createLinearGradient(
        centerX - radius * 0.4,
        centerY - radius * 0.55,
        centerX + radius * 0.3,
        centerY + radius * 0.7,
      );
      landGradient.addColorStop(0, "#c6d6a8");
      landGradient.addColorStop(0.48, "#92b997");
      landGradient.addColorStop(1, "#668e7d");
      context.fillStyle = landGradient;
      context.strokeStyle = "rgba(236, 242, 218, 0.42)";
      context.lineWidth = Math.max(0.7, radius * 0.003);

      for (const landmass of LANDMASSES) {
        const projected = landmass.map(([lon, lat]) =>
          projectPoint(lon, lat, rotation, tilt, centerX, centerY, radius),
        );
        const visible = projected.filter((point) => point.depth > -0.12);
        if (visible.length < 4) continue;
        const averageDepth = visible.reduce((sum, point) => sum + point.depth, 0) / visible.length;
        context.globalAlpha = Math.max(0.34, Math.min(0.97, 0.42 + averageDepth * 0.56));
        context.beginPath();
        visible.forEach((point, index) => {
          if (index === 0) context.moveTo(point.x, point.y);
          else context.lineTo(point.x, point.y);
        });
        context.closePath();
        context.fill();
        context.stroke();
      }
      context.globalAlpha = 1;

      context.lineWidth = Math.max(0.55, radius * 0.0017);
      for (let latitude = -60; latitude <= 60; latitude += 20) {
        context.strokeStyle = latitude === 0
          ? "rgba(227, 244, 232, 0.32)"
          : "rgba(215, 238, 232, 0.16)";
        drawCurve(
          (progress) => [progress * 360 - 180, latitude],
          centerX,
          centerY,
          radius,
          tilt,
        );
      }
      context.strokeStyle = "rgba(221, 239, 231, 0.14)";
      for (let longitude = -160; longitude <= 180; longitude += 40) {
        drawCurve(
          (progress) => [longitude, progress * 180 - 90],
          centerX,
          centerY,
          radius,
          tilt,
        );
      }

      context.lineCap = "round";
      for (let band = 0; band < 7; band += 1) {
        const latitude = -58 + band * 18;
        context.strokeStyle = `rgba(246, 250, 241, ${0.13 + (band % 3) * 0.035})`;
        context.lineWidth = Math.max(2, radius * (0.008 + (band % 2) * 0.003));
        drawCurve(
          (progress) => [
            progress * 360 - 180,
            latitude + Math.sin(progress * Math.PI * 4 + band) * 3.5,
          ],
          centerX,
          centerY,
          radius,
          tilt,
        );
      }

      const dayShade = context.createLinearGradient(
        centerX - radius * 0.15,
        centerY - radius * 0.75,
        centerX + radius * 0.68,
        centerY + radius * 0.45,
      );
      dayShade.addColorStop(0, "rgba(255, 248, 218, 0.16)");
      dayShade.addColorStop(0.5, "rgba(30, 69, 81, 0)");
      dayShade.addColorStop(1, "rgba(16, 43, 61, 0.32)");
      context.fillStyle = dayShade;
      context.beginPath();
      context.arc(centerX, centerY, radius, 0, Math.PI * 2);
      context.fill();
      context.restore();

      context.beginPath();
      context.arc(centerX, centerY, radius * 1.008, 0, Math.PI * 2);
      context.strokeStyle = "rgba(240, 249, 232, 0.72)";
      context.lineWidth = Math.max(1, radius * 0.004);
      context.stroke();

      if (!reducedMotion.matches && pageVisible) schedule();
    };

    const observer = new ResizeObserver(resize);
    observer.observe(canvas);
    resize();
    window.addEventListener("pointermove", handlePointerMove, { passive: true });
    document.addEventListener("visibilitychange", handleVisibilityChange);
    reducedMotion.addEventListener("change", handleMotionChange);
    schedule();

    return () => {
      if (frame !== null) cancelAnimationFrame(frame);
      observer.disconnect();
      window.removeEventListener("pointermove", handlePointerMove);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      reducedMotion.removeEventListener("change", handleMotionChange);
    };
  }, []);

  return (
    <div className={`earth-backdrop${canvasReady === false ? " is-fallback" : ""}`} aria-hidden="true">
      <canvas ref={canvasRef} />
      <div className="earth-atmosphere-fallback" />
    </div>
  );
}
