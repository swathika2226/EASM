const BASE_FIELD_CLASS =
  'block w-full rounded-lg border bg-[#111827] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 transition-colors focus:outline-none focus:ring-2 focus:ring-[#3B82F6]/30 disabled:cursor-not-allowed disabled:opacity-60';

function FieldWrapper({ id, label, required, error, helperText, children }) {
  return (
    <div className="space-y-1.5">
      {label && (
        <label
          htmlFor={id}
          className="block text-xs font-medium text-slate-300"
        >
          {label}
          {required && <span className="ml-1 text-red-400">*</span>}
        </label>
      )}
      {children}
      {error ? (
        <p id={`${id}-error`} className="text-xs text-red-400" role="alert">
          {error}
        </p>
      ) : (
        helperText && <p className="text-xs text-slate-500">{helperText}</p>
      )}
    </div>
  );
}

export function InputField({
  id,
  name,
  label,
  type = 'text',
  value,
  onChange,
  placeholder,
  error,
  helperText,
  required = false,
  disabled = false,
  className = '',
}) {
  return (
    <FieldWrapper
      id={id}
      label={label}
      required={required}
      error={error}
      helperText={helperText}
    >
      <input
        id={id}
        name={name || id}
        type={type}
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        disabled={disabled}
        aria-invalid={Boolean(error)}
        aria-describedby={error ? `${id}-error` : undefined}
        className={`${BASE_FIELD_CLASS} ${
          error
            ? 'border-red-500/70 focus:border-red-500'
            : 'border-slate-700/90 focus:border-[#3B82F6]'
        } ${className}`}
      />
    </FieldWrapper>
  );
}

export function SelectField({
  id,
  name,
  label,
  value,
  onChange,
  options = [],
  placeholder = 'Select an option',
  error,
  helperText,
  required = false,
  disabled = false,
  className = '',
}) {
  return (
    <FieldWrapper
      id={id}
      label={label}
      required={required}
      error={error}
      helperText={helperText}
    >
      <select
        id={id}
        name={name || id}
        value={value}
        onChange={onChange}
        disabled={disabled}
        aria-invalid={Boolean(error)}
        aria-describedby={error ? `${id}-error` : undefined}
        className={`${BASE_FIELD_CLASS} ${
          error
            ? 'border-red-500/70 focus:border-red-500'
            : 'border-slate-700/90 focus:border-[#3B82F6]'
        } ${className}`}
      >
        {placeholder && (
          <option value="" className="text-slate-500">
            {placeholder}
          </option>
        )}
        {options.map((option) => {
          const optValue = typeof option === 'string' ? option : option.value;
          const optLabel = typeof option === 'string' ? option : option.label;
          return (
            <option key={optValue} value={optValue}>
              {optLabel}
            </option>
          );
        })}
      </select>
    </FieldWrapper>
  );
}

export function TextareaField({
  id,
  name,
  label,
  value,
  onChange,
  placeholder,
  rows = 3,
  error,
  helperText,
  required = false,
  disabled = false,
  className = '',
}) {
  return (
    <FieldWrapper
      id={id}
      label={label}
      required={required}
      error={error}
      helperText={helperText}
    >
      <textarea
        id={id}
        name={name || id}
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        rows={rows}
        disabled={disabled}
        aria-invalid={Boolean(error)}
        aria-describedby={error ? `${id}-error` : undefined}
        className={`${BASE_FIELD_CLASS} resize-y ${
          error
            ? 'border-red-500/70 focus:border-red-500'
            : 'border-slate-700/90 focus:border-[#3B82F6]'
        } ${className}`}
      />
    </FieldWrapper>
  );
}
