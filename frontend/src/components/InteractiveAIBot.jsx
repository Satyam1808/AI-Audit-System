import React, { useState, useEffect, useRef } from 'react';

export default function InteractiveAIBot({
  isUsernameFocused = false,
  isPasswordFocused = false,
  isSubmitting = false,
}) {
  const containerRef = useRef(null);
  const [headTransform, setHeadTransform] = useState({ rotateX: 0, rotateY: 0 });
  const [eyeOffset, setEyeOffset] = useState({ x: 0, y: 0 });
  const [isHovered, setIsHovered] = useState(false);

  // Mouse tracking for interactive 3D head & eye parallax
  useEffect(() => {
    let animId;

    const handleMouseMove = (e) => {
      if (!containerRef.current) return;
      const rect = containerRef.current.getBoundingClientRect();
      const centerX = rect.left + rect.width / 2;
      const centerY = rect.top + rect.height / 2;

      const deltaX = (e.clientX - centerX) / (window.innerWidth / 2);
      const deltaY = (e.clientY - centerY) / (window.innerHeight / 2);

      const clampedX = Math.max(-1, Math.min(1, deltaX));
      const clampedY = Math.max(-1, Math.min(1, deltaY));

      animId = requestAnimationFrame(() => {
        if (isPasswordFocused) {
          // When password is typed, bot turns away discreetly into privacy mode
          setHeadTransform({ rotateX: -12, rotateY: 15 });
          setEyeOffset({ x: 14, y: 14 });
        } else if (isUsernameFocused) {
          // When username is focused, bot leans forward attentively towards the form
          setHeadTransform({ rotateX: -clampedY * 8 + 4, rotateY: 16 });
          setEyeOffset({ x: 14, y: 2 });
        } else {
          // Free look tracking mouse cursor across the screen
          setHeadTransform({
            rotateX: -clampedY * 18,
            rotateY: clampedX * 20,
          });
          setEyeOffset({
            x: clampedX * 16,
            y: clampedY * 10,
          });
        }
      });
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      cancelAnimationFrame(animId);
    };
  }, [isPasswordFocused, isUsernameFocused]);

  return (
    <div
      ref={containerRef}
      className={`ai-bot-stage ${isHovered ? 'bot-hovered' : ''}`}
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      role="img"
      aria-label="AI Agent Security Core"
    >
      {/* ── 1. Planar Rotating Radar HUD Rings (ULTRA LIGHT & SUBTLE) ── */}
      <svg
        viewBox="0 0 360 360"
        className="ai-bot-hud-svg"
        aria-hidden="true"
      >
        {/* Whisper-light subtle guide tracks */}
        <circle
          cx="180"
          cy="160"
          r="122"
          fill="none"
          stroke="rgba(255, 255, 255, 0.025)"
          strokeWidth="0.6"
          strokeDasharray="3 5"
        />
        <circle
          cx="180"
          cy="160"
          r="95"
          fill="none"
          stroke="rgba(255, 255, 255, 0.015)"
          strokeWidth="0.6"
        />

        {/* Outer Ultra-Light Segmented Orbital Ring with Micro-Satellites (Clockwise) */}
        <g className="radar-orbit-clockwise">
          <circle
            cx="180"
            cy="160"
            r="148"
            fill="none"
            stroke="rgba(255, 80, 24, 0.22)"
            strokeWidth="1"
            strokeDasharray="45 28 85 28 25 55"
          />
          {/* Subtle micro-satellites on r=148 */}
          <circle cx="180" cy="12" r="2.2" fill="#ff5018" opacity="0.45" />
          <circle cx="328" cy="160" r="1.8" fill="#00d4ff" opacity="0.45" />
          <circle cx="180" cy="308" r="1.8" fill="#ffffff" opacity="0.35" />
          <circle cx="32" cy="160" r="1.8" fill="#ff5018" opacity="0.45" />
        </g>

        {/* Inner Ultra-Light Counter-Rotating Orbit (Counter-Clockwise) */}
        <g className="radar-orbit-counter">
          <circle
            cx="180"
            cy="160"
            r="122"
            fill="none"
            stroke="rgba(255, 255, 255, 0.05)"
            strokeWidth="0.6"
            strokeDasharray="20 14 40 16"
          />
          {/* Subtle micro-satellites on r=122 */}
          <circle cx="94" cy="74" r="1.6" fill="#ff5018" opacity="0.35" />
          <circle cx="266" cy="246" r="1.6" fill="#00d4ff" opacity="0.35" />
        </g>
      </svg>

      {/* ── 2. Interactive AI Agent Character (3D Head Tilt, Parallax Eyes, Form-Reactive) ── */}
      <svg
        viewBox="0 0 360 360"
        className="ai-bot-character-svg"
        style={{
          transform: `perspective(900px) rotateX(${headTransform.rotateX}deg) rotateY(${headTransform.rotateY}deg)`,
          transition: isPasswordFocused || isUsernameFocused
            ? 'transform 0.35s ease-out'
            : 'transform 0.08s ease-out',
        }}
      >
        <defs>
          {/* Clip path for eye visor boundary */}
          <clipPath id="visorClip">
            <rect x="95" y="125" width="170" height="66" rx="33" />
          </clipPath>
        </defs>

        {/* ── Floating Shoulders & Cyber Torso ── */}
        <g className="bot-torso-group">
          {/* Neck hydraulics */}
          <rect x="170" y="220" width="20" height="32" rx="4" fill="#1b1b22" />
          <path d="M152 232 L168 244 M208 232 L192 244" stroke="#ff5018" strokeWidth="2" />

          {/* Upper Chest / Collar Plating */}
          <path
            d="M120 250 L180 268 L240 250 L265 290 L180 325 L95 290 Z"
            fill="#16161c"
            stroke="#272730"
            strokeWidth="2"
          />

          {/* Left Shoulder Armor */}
          <path
            d="M95 285 L60 305 L80 340 L125 315 Z"
            fill="#1c1c24"
            stroke="#2d2d38"
            strokeWidth="2"
          />
          <path d="M68 312 L85 332" stroke="#ff5018" strokeWidth="2.5" />

          {/* Right Shoulder Armor */}
          <path
            d="M265 285 L300 305 L280 340 L235 315 Z"
            fill="#1c1c24"
            stroke="#2d2d38"
            strokeWidth="2"
          />
          <path d="M292 312 L275 332" stroke="#ff5018" strokeWidth="2.5" />

          {/* Central Hexagonal Core Reactor */}
          <polygon
            points="180,274 196,283 196,301 180,310 164,301 164,283"
            fill="#0f0f13"
            stroke="#ff5018"
            strokeWidth="2"
          />
          <polygon
            points="180,280 190,286 190,298 180,304 170,298 170,286"
            fill={isSubmitting ? '#00d4ff' : '#ff5018'}
            className="bot-core-pulsar"
          />
        </g>

        {/* ── Interactive Head & Visor ── */}
        <g className="bot-head-group">
          {/* Ear Sensor Pods */}
          {/* Left Ear */}
          <rect x="74" y="132" width="16" height="52" rx="8" fill="#1f1f28" stroke="#2c2c38" strokeWidth="2" />
          <circle cx="82" cy="158" r="4.5" fill="#ff5018" />
          <path d="M82 132 L82 108" stroke="#ff5018" strokeWidth="2" />
          <circle cx="82" cy="106" r="3.5" fill="#ff5018" />

          {/* Right Ear */}
          <rect x="270" y="132" width="16" height="52" rx="8" fill="#1f1f28" stroke="#2c2c38" strokeWidth="2" />
          <circle cx="278" cy="158" r="4.5" fill="#ff5018" />
          <path d="M278 132 L278 108" stroke="#ff5018" strokeWidth="2" />
          <circle cx="278" cy="106" r="3.5" fill="#ff5018" />

          {/* Outer Helmet Chassis */}
          <path
            d="M95 158 C95 86 135 62 180 62 C225 62 265 86 265 158 C265 210 228 230 180 230 C132 230 95 210 95 158 Z"
            fill="#18181f"
            stroke="#2e2e3a"
            strokeWidth="2.5"
          />

          {/* White Forehead Armor Plate (High-Contrast Cyber Aesthetic) */}
          <path
            d="M125 96 C140 82 160 76 180 76 C200 76 220 82 235 96 L220 120 C208 114 195 110 180 110 C165 110 152 114 140 120 Z"
            fill="#f4f4f8"
          />

          {/* Faceplate Visor Chamber */}
          <rect
            x="95"
            y="125"
            width="170"
            height="66"
            rx="33"
            fill="#09090c"
            stroke="#262632"
            strokeWidth="2"
          />

          {/* Visor Content (Eyes or Privacy Shield or Scan Mode) */}
          <g clipPath="url(#visorClip)">
            {isPasswordFocused ? (
              /* Privacy Shield Mode: Eyes become closed security shield bars */
              <g className="bot-privacy-shield">
                <rect x="114" y="154" width="52" height="6" rx="3" fill="#ff5018" />
                <rect x="194" y="154" width="52" height="6" rx="3" fill="#ff5018" />
                <circle cx="180" cy="157" r="3" fill="#00d4ff" />
              </g>
            ) : isSubmitting ? (
              /* Submitting / Scanning Mode: Active radar beam sweeps */
              <g className="bot-scan-beam-group">
                <rect x="95" y="125" width="170" height="66" fill="#00d4ff" opacity="0.12" />
                <rect x="110" y="152" width="140" height="8" rx="4" fill="#00d4ff" />
              </g>
            ) : (
              /* Normal / Attentive Tracking Mode: Dynamic Pupils Follow Cursor */
              <g
                style={{
                  transform: `translate(${eyeOffset.x}px, ${eyeOffset.y}px)`,
                  transition: isUsernameFocused ? 'transform 0.25s ease-out' : 'transform 0.08s ease-out',
                }}
              >
                {/* Left Eye */}
                <circle
                  cx="140"
                  cy="156"
                  r={isUsernameFocused ? 18 : 16}
                  fill="#ff5018"
                />
                <circle
                  cx="140"
                  cy="156"
                  r="7"
                  fill="#000000"
                />
                <circle
                  cx="144"
                  cy="152"
                  r="4"
                  fill="#ffffff"
                />

                {/* Right Eye */}
                <circle
                  cx="220"
                  cy="156"
                  r={isUsernameFocused ? 18 : 16}
                  fill="#ff5018"
                />
                <circle
                  cx="220"
                  cy="156"
                  r="7"
                  fill="#000000"
                />
                <circle
                  cx="224"
                  cy="152"
                  r="4"
                  fill="#ffffff"
                />

                {/* Focus lock-on brackets when username is active */}
                {isUsernameFocused && (
                  <path
                    d="M115 146 L110 146 L110 166 L115 166 M245 146 L250 146 L250 166 L245 166"
                    stroke="#00d4ff"
                    strokeWidth="2"
                    fill="none"
                  />
                )}
              </g>
            )}
          </g>

          {/* Chin Sensor Grille */}
          <path d="M165 212 L195 212 M168 217 L192 217" stroke="#333340" strokeWidth="2" />
        </g>
      </svg>
    </div>
  );
}
