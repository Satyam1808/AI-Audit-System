import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiUser, FiLogIn, FiEye, FiEyeOff } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { login, setToken, getToken } from '../services/api';
import InteractiveAIBot from '../components/InteractiveAIBot';

export default function Login() {
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [isUsernameFocused, setIsUsernameFocused] = useState(false);
  const [isPasswordFocused, setIsPasswordFocused] = useState(false);

  // If already authenticated, skip straight to the dashboard
  useEffect(() => {
    if (getToken()) navigate('/', { replace: true });
  }, [navigate]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      toast.error('Enter both username and password');
      return;
    }
    setLoading(true);
    try {
      const res = await login({ username: username.trim(), password });
      const token = res.data?.data?.token || res.data?.token;
      if (!token) throw new Error('No session token returned');
      setToken(token);
      toast.success('Access granted — welcome');
      navigate('/', { replace: true });
    } catch (err) {
      const msg =
        err.response?.data?.error?.message ||
        err.response?.data?.error ||
        err.response?.data?.message ||
        err.message ||
        'Authentication failed';
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      {/* ── Left Side: Brand Showcase & Interactive AI Agent Bot ── */}
      <div className="login-showcase">
        {/* Subtle background radar circles */}
        <div className="showcase-rings" aria-hidden="true">
          <div className="ring ring-1" />
          <div className="ring ring-2" />
          <div className="ring ring-3" />
        </div>

        <div className="showcase-top">
          <p className="showcase-tagline">
            Enterprise AI Security & Governance – automated audit solutions for your models.
          </p>
          <h1 className="showcase-headline">
            Audit & Secure<br />your AI systems
          </h1>
        </div>

        {/* Interactive AI Agent Bot Showcase (No box, no text, cursor-tracking & reactive) */}
        <div className="showcase-agent-wrap" aria-hidden="true">
          <InteractiveAIBot
            isUsernameFocused={isUsernameFocused}
            isPasswordFocused={isPasswordFocused}
            isSubmitting={loading}
          />
        </div>

        {/* Subtle Bottom Brand Glyph */}
        <div className="showcase-bottom-glyph" aria-hidden="true">
          <div className="small-glyph-circle">
            <span className="small-glyph-inner" />
          </div>
        </div>
      </div>

      {/* ── Right Side: Dark Mode Sign-In Card ── */}
      <div className="login-card-container">
        <div className="login-card">
          {/* Top Bar: Brand Logo & Sign Up Link */}
          <div className="login-card-topbar">
            <div className="login-brand">
              <div className="login-brand-circle" />
              <span className="login-brand-name">AI System Audit</span>
            </div>
            <button
              type="button"
              className="login-signup-link"
              onClick={() => navigate('/signup')}
            >
              <FiUser className="signup-icon" />
              <span>Sign Up</span>
            </button>
          </div>

          {/* Center Form Area */}
          <div className="login-card-center">
            <h2 className="login-heading">Sign In</h2>

            <form onSubmit={handleSubmit} className="login-form-inner" noValidate>
              {/* Email or Username pill input */}
              <div className="login-input-group">
                <input
                  type="text"
                  className="login-pill-input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  onFocus={() => setIsUsernameFocused(true)}
                  onBlur={() => setIsUsernameFocused(false)}
                  placeholder="Email or Username"
                  autoComplete="username"
                  autoFocus
                  disabled={loading}
                />
              </div>

              {/* Password pill input with eye toggle */}
              <div className="login-input-group password-group">
                <input
                  type={showPassword ? 'text' : 'password'}
                  className="login-pill-input"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onFocus={() => setIsPasswordFocused(true)}
                  onBlur={() => setIsPasswordFocused(false)}
                  placeholder="Password"
                  autoComplete="current-password"
                  disabled={loading}
                />
                <button
                  type="button"
                  className="password-toggle-btn"
                  onClick={() => setShowPassword((s) => !s)}
                  tabIndex={-1}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <FiEyeOff /> : <FiEye />}
                </button>
              </div>

              {/* Forgot password */}
              <div className="forgot-password-wrap">
                <button
                  type="button"
                  className="forgot-password-link"
                  onClick={() => toast.info('Contact administrator to reset credentials')}
                >
                  Forgot password?
                </button>
              </div>

              {/* Solid Sign In Button (NO GRADIENT) */}
              <button
                type="submit"
                className="login-pill-btn"
                disabled={loading}
              >
                {loading ? (
                  <span className="login-pill-spinner" aria-hidden="true" />
                ) : (
                  <FiLogIn className="btn-icon" />
                )}
                <span>{loading ? 'Signing In...' : 'Sign In'}</span>
              </button>
            </form>
          </div>

          {/* Footer */}
          <div className="login-card-footer">
            <span className="footer-copyright">© 2026 AI System Audit Inc.</span>
            <div className="footer-links">
              <button
                type="button"
                className="footer-link-btn"
                onClick={() => toast.info('Support: security-team@local')}
              >
                Contact Us
              </button>
              <div className="footer-lang">
                <span>English</span>
                <span className="lang-arrow">⌄</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
