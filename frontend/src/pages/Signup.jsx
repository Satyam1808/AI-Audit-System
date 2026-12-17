import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { FiUser, FiMail, FiLock, FiEye, FiEyeOff, FiCheck, FiArrowRight } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { register, setToken, getToken } from '../services/api';
import InteractiveAIBot from '../components/InteractiveAIBot';

export default function Signup() {
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [role, setRole] = useState('operator');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [loading, setLoading] = useState(false);

  const [isUsernameFocused, setIsUsernameFocused] = useState(false);
  const [isPasswordFocused, setIsPasswordFocused] = useState(false);

  // If already authenticated, skip straight to the dashboard
  useEffect(() => {
    if (getToken()) navigate('/', { replace: true });
  }, [navigate]);

  const handleSubmit = async (e) => {
    e.preventDefault();

    if (!username.trim()) {
      toast.error('Please enter a username');
      return;
    }
    if (username.trim().length < 3) {
      toast.error('Username must be at least 3 characters');
      return;
    }
    if (!email.trim() || !email.includes('@')) {
      toast.error('Please enter a valid email address');
      return;
    }
    if (!password) {
      toast.error('Please enter a password');
      return;
    }
    if (password.length < 6) {
      toast.error('Password must be at least 6 characters');
      return;
    }
    if (password !== confirmPassword) {
      toast.error('Passwords do not match');
      return;
    }

    setLoading(true);
    try {
      const res = await register({
        username: username.trim(),
        email: email.trim().toLowerCase(),
        password,
        role,
      });

      const token = res.data?.data?.token || res.data?.token;
      if (!token) throw new Error('No session token returned');

      setToken(token);
      toast.success('Account created successfully — welcome');
      navigate('/', { replace: true });
    } catch (err) {
      toast.error(err.message || 'Registration failed');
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
            Create Operator<br />Account
          </h1>
        </div>

        {/* Interactive AI Agent Bot Showcase */}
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

      {/* ── Right Side: Dark Mode Sign-Up Card ── */}
      <div className="login-card-container">
        <div className="login-card">
          {/* Top Bar: Brand Logo & Sign In Link */}
          <div className="login-card-topbar">
            <div className="login-brand">
              <div className="login-brand-circle" />
              <span className="login-brand-name">AI System Audit</span>
            </div>
            <button
              type="button"
              className="login-signup-link"
              onClick={() => navigate('/login')}
            >
              <FiUser className="signup-icon" />
              <span>Sign In</span>
            </button>
          </div>

          {/* Center Form Area */}
          <div className="login-card-center">
            <h2 className="login-heading">Sign Up</h2>
            <p className="signup-subheading">Create your security operator account</p>

            <form onSubmit={handleSubmit} className="login-form-inner" noValidate>
              {/* Username pill input */}
              <div className="login-input-group">
                <input
                  type="text"
                  className="login-pill-input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  onFocus={() => setIsUsernameFocused(true)}
                  onBlur={() => setIsUsernameFocused(false)}
                  placeholder="Username (min. 3 chars)"
                  autoComplete="username"
                  autoFocus
                  disabled={loading}
                />
              </div>

              {/* Email pill input */}
              <div className="login-input-group">
                <input
                  type="email"
                  className="login-pill-input"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onFocus={() => setIsUsernameFocused(true)}
                  onBlur={() => setIsUsernameFocused(false)}
                  placeholder="Email address"
                  autoComplete="email"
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
                  placeholder="Password (min. 6 chars)"
                  autoComplete="new-password"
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

              {/* Confirm Password pill input with eye toggle */}
              <div className="login-input-group password-group">
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  className="login-pill-input"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  onFocus={() => setIsPasswordFocused(true)}
                  onBlur={() => setIsPasswordFocused(false)}
                  placeholder="Confirm password"
                  autoComplete="new-password"
                  disabled={loading}
                />
                <button
                  type="button"
                  className="password-toggle-btn"
                  onClick={() => setShowConfirmPassword((s) => !s)}
                  tabIndex={-1}
                  aria-label={showConfirmPassword ? 'Hide password' : 'Show password'}
                >
                  {showConfirmPassword ? <FiEyeOff /> : <FiEye />}
                </button>
              </div>

              {/* Role selection pills */}
              <div className="signup-role-group">
                <span className="role-label">Account Role:</span>
                <div className="role-pills">
                  <button
                    type="button"
                    className={`role-pill-btn ${role === 'operator' ? 'active' : ''}`}
                    onClick={() => setRole('operator')}
                  >
                    {role === 'operator' && <FiCheck className="role-check" />}
                    <span>Security Operator</span>
                  </button>
                  <button
                    type="button"
                    className={`role-pill-btn ${role === 'auditor' ? 'active' : ''}`}
                    onClick={() => setRole('auditor')}
                  >
                    {role === 'auditor' && <FiCheck className="role-check" />}
                    <span>Lead Auditor</span>
                  </button>
                </div>
              </div>

              {/* Solid Sign Up Button (CRITICAL: NO GRADIENT) */}
              <button
                type="submit"
                className="login-pill-btn"
                disabled={loading}
              >
                {loading ? (
                  <span className="login-pill-spinner" aria-hidden="true" />
                ) : (
                  <FiArrowRight className="btn-icon" />
                )}
                <span>{loading ? 'Creating Account...' : 'Create Account'}</span>
              </button>

              {/* Already have an account */}
              <div className="signup-switch-wrap">
                <span>Already registered?</span>{' '}
                <Link to="/login" className="signup-switch-link">
                  Sign in here
                </Link>
              </div>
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

