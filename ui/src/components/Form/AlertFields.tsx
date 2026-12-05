import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { useState } from "react";

// 观测告警阈值表单的原子组件。
//
// 这些组件只做展示与受控输入，值由 Formik 通过 values/onChange 传入，
// 与项目中其它 Form 组件的交互方式保持一致。

interface NumberFieldProps {
	id: string;
	label: string;
	value: number;
	onChange: (value: number) => void;
	help?: string;
	min?: number;
	max?: number;
	step?: number;
	suffix?: string;
	disabled?: boolean;
}

export function NumberField({
	id,
	label,
	value,
	onChange,
	help,
	min,
	max,
	step,
	suffix,
	disabled = false,
}: NumberFieldProps) {
	return (
		<div>
			<label className="form-label" htmlFor={id} style={{ minHeight: 22 }}>
				{label}
			</label>
			<div className="input-group">
				<input
					id={id}
					type="number"
					className="form-control"
					// value 可能是 undefined/NaN（配置未加载完），此时显示空串而非 "NaN"。
					value={typeof value === "number" && Number.isFinite(value) ? value : ""}
					min={min}
					max={max}
					step={step ?? 1}
					disabled={disabled}
					onChange={(event) => {
						const raw = event.target.value;
						// 空输入回传 0，交由校验统一提示。
						if (raw === "") {
							onChange(0);
							return;
						}
						const next = Number(raw);
						onChange(Number.isFinite(next) ? next : 0);
					}}
				/>
				{suffix ? <span className="input-group-text">{suffix}</span> : null}
			</div>
			{/* 固定 help 区域高度，避免有无说明文字的字段高度不齐。 */}
			<small className="text-muted d-block" style={{ minHeight: 18 }}>
				{help ?? ""}
			</small>
		</div>
	);
}

interface TextFieldProps {
	id: string;
	label: string;
	value: string;
	onChange: (value: string) => void;
	help?: string;
	placeholder?: string;
	disabled?: boolean;
	invalid?: boolean;
}

export function TextField({
	id,
	label,
	value,
	onChange,
	help,
	placeholder,
	disabled = false,
	invalid = false,
}: TextFieldProps) {
	return (
		<div>
			<label className="form-label" htmlFor={id}>
				{label}
			</label>
			<input
				id={id}
				type="text"
				className={`form-control${invalid ? " is-invalid" : ""}`}
				value={value}
				placeholder={placeholder}
				disabled={disabled}
				autoComplete="off"
				onChange={(event) => onChange(event.target.value)}
			/>
			{help ? <small className="text-muted">{help}</small> : null}
		</div>
	);
}

interface SelectFieldProps {
	id: string;
	label: string;
	value: string;
	onChange: (value: string) => void;
	options: ReadonlyArray<{ value: string; label: string }>;
	help?: string;
	disabled?: boolean;
}

export function SelectField({
	id,
	label,
	value,
	onChange,
	options,
	help,
	disabled = false,
}: SelectFieldProps) {
	return (
		<div>
			<label className="form-label" htmlFor={id}>
				{label}
			</label>
			<select
				id={id}
				className="form-select"
				value={value}
				disabled={disabled}
				onChange={(event) => onChange(event.target.value)}
			>
				{options.map((option) => (
					<option value={option.value} key={option.value}>
						{option.label}
					</option>
				))}
			</select>
			{help ? <small className="text-muted">{help}</small> : null}
		</div>
	);
}

interface SwitchFieldProps {
	id: string;
	label: string;
	checked: boolean;
	onChange: (checked: boolean) => void;
	help?: string;
	disabled?: boolean;
}

export function SwitchField({ id, label, checked, onChange, help, disabled = false }: SwitchFieldProps) {
	return (
		<label className="form-check form-switch" htmlFor={id}>
			<input
				id={id}
				className="form-check-input"
				type="checkbox"
				checked={checked}
				disabled={disabled}
				onChange={(event) => onChange(event.target.checked)}
			/>
			<span className="form-check-label">
				{label}
				{help ? <span className="d-block text-muted small">{help}</span> : null}
			</span>
		</label>
	);
}

interface CollapsibleSectionProps {
	title: string;
	summary?: string;
	children: ReactNode;
	defaultOpen?: boolean;
}

// CollapsibleSection 可折叠分组，用于把「高级规则」默认收起。
export function CollapsibleSection({ title, summary, children, defaultOpen = false }: CollapsibleSectionProps) {
	const [open, setOpen] = useState(defaultOpen);
	return (
		<div className="border rounded mb-3">
			<button
				type="button"
				className="btn btn-ghost w-100 d-flex align-items-center justify-content-between px-3 py-2"
				onClick={() => setOpen(!open)}
				aria-expanded={open}
			>
				<span className="d-flex align-items-center gap-2">
					{open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />}
					<span className="fw-semibold">{title}</span>
				</span>
				{summary ? <span className="text-muted small">{summary}</span> : null}
			</button>
			{open ? <div className="px-3 pb-3">{children}</div> : null}
		</div>
	);
}
