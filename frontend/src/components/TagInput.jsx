import React, { useState } from 'react';

export default function TagInput({ tags = [], onChange, placeholder }) {
  const [input, setInput] = useState('');

  const addTag = (val) => {
    const tag = val.trim().toLowerCase();
    if (tag && !tags.includes(tag)) {
      onChange([...tags, tag]);
    }
    setInput('');
  };

  const removeTag = (idx) => {
    onChange(tags.filter((_, i) => i !== idx));
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addTag(input);
    } else if (e.key === 'Backspace' && !input && tags.length) {
      removeTag(tags.length - 1);
    }
  };

  return (
    <div className="tag-input-wrapper" onClick={(e) => e.currentTarget.querySelector('input')?.focus()}>
      {tags.map((tag, i) => (
        <span key={i} className="tag tag-cyan tag-removable" onClick={() => removeTag(i)}>
          {tag}
          <span style={{ marginLeft: 4, cursor: 'pointer', fontWeight: 700 }}>×</span>
        </span>
      ))}
      <input
        value={input}
        onChange={(e) => setInput(e.target.value)}
        onKeyDown={handleKeyDown}
        placeholder={tags.length === 0 ? (placeholder || 'Type and press Enter…') : ''}
      />
    </div>
  );
}
