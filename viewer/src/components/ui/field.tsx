import { MagnifyingGlassIcon } from "@phosphor-icons/react";

const control = "h-12 border-b-2 border-dashed border-walnut bg-linen-pale text-iron placeholder:text-walnut";

interface SearchProps {
  label: string;
  placeholder: string;
  value: string;
  onChange: (value: string) => void;
}

export function SearchField({ label, placeholder, value, onChange }: SearchProps) {
  return (
    <div className="relative min-w-0 grow sm:max-w-sm">
      <MagnifyingGlassIcon weight="duotone" size={18} aria-hidden className="absolute top-1/2 left-3 -translate-y-1/2 text-walnut" />
      <input
        type="search"
        aria-label={label}
        placeholder={placeholder}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={`${control} w-full pr-3 pl-10`}
      />
    </div>
  );
}

interface SelectProps {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}

export function SelectField({ label, value, options, onChange }: SelectProps) {
  return (
    <select aria-label={label} value={value} onChange={(event) => onChange(event.target.value)} className={`${control} px-3`}>
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}
