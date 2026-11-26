import { Component, forwardRef } from '@angular/core';
import {
  AbstractControl,
  ControlValueAccessor,
  NG_VALIDATORS,
  NG_VALUE_ACCESSOR,
  ValidationErrors,
  Validator,
} from '@angular/forms';

// Limits of the API: the request value may have at most 24576 characters, the decoded image at most 16 KiB.
export const MAX_ICON_LENGTH = 24576;
export const MAX_ICON_FILE_SIZE = 16 * 1024;

// Base64 prefixes of common image formats, used to pick a MIME type for the preview of raw base64.
const BASE64_SIGNATURES: [string, string][] = [
  ['iVBORw0KGgo', 'image/png'],
  ['/9j/', 'image/jpeg'],
  ['R0lGOD', 'image/gif'],
  ['UklGR', 'image/webp'],
  ['PHN2Zy', 'image/svg+xml'], // "<svg"
  ['PD94bW', 'image/svg+xml'], // "<?xml"
];

// Builds a URL for the <img> preview of an icon given as a data URI, SVG markup or raw base64.
// The icon is only ever rendered through <img src>, never as inline HTML.
export function iconPreviewSrc(raw: string | null | undefined): string {
  const value = (raw ?? '').trim();
  if (!value) {
    return '';
  }
  if (/^data:/i.test(value)) {
    return value;
  }
  if (value.startsWith('<')) {
    return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(value);
  }
  const base64 = value.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
    return '';
  }
  const mime = BASE64_SIGNATURES.find(([prefix]) => base64.startsWith(prefix))?.[1] ?? 'image/png';
  return `data:${mime};base64,${base64}`;
}

@Component({
  selector: 'cnsl-provider-icon',
  templateUrl: './provider-icon.component.html',
  styleUrls: ['./provider-icon.component.scss'],
  providers: [
    {
      provide: NG_VALUE_ACCESSOR,
      useExisting: forwardRef(() => ProviderIconComponent),
      multi: true,
    },
    {
      provide: NG_VALIDATORS,
      useExisting: forwardRef(() => ProviderIconComponent),
      multi: true,
    },
  ],
  standalone: false,
})
export class ProviderIconComponent implements ControlValueAccessor, Validator {
  public readonly accept = 'image/svg+xml,image/png,image/jpeg,image/gif,image/webp';
  public readonly maxLength = MAX_ICON_LENGTH;
  public readonly maxFileSizeKiB = MAX_ICON_FILE_SIZE / 1024;

  public value: string = '';
  public previewSrc: string = '';
  public previewFailed: boolean = false;
  public disabled: boolean = false;
  public fileTooLarge: boolean = false;

  private onChange: (value: string) => void = () => {};
  public onTouched: () => void = () => {};

  public onTextInput(event: Event): void {
    this.setValue((event.target as HTMLTextAreaElement | null)?.value ?? '');
  }

  public onFileSelected(input: HTMLInputElement): void {
    const file = input.files?.item(0);
    // reset, so that selecting the same file again triggers a change event
    input.value = '';
    if (!file || this.disabled) {
      return;
    }
    this.fileTooLarge = file.size > MAX_ICON_FILE_SIZE;
    if (this.fileTooLarge) {
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        this.setValue(reader.result);
      }
    };
    reader.readAsDataURL(file);
  }

  public clear(): void {
    this.setValue('');
  }

  public writeValue(value: string | null): void {
    this.updateValue(value ?? '');
  }

  public registerOnChange(fn: (value: string) => void): void {
    this.onChange = fn;
  }

  public registerOnTouched(fn: () => void): void {
    this.onTouched = fn;
  }

  public setDisabledState(isDisabled: boolean): void {
    this.disabled = isDisabled;
  }

  public validate(control: AbstractControl): ValidationErrors | null {
    const value = typeof control.value === 'string' ? control.value.trim() : '';
    return value.length > MAX_ICON_LENGTH ? { iconTooLong: { max: MAX_ICON_LENGTH } } : null;
  }

  public get tooLong(): boolean {
    return this.value.trim().length > MAX_ICON_LENGTH;
  }

  private setValue(value: string): void {
    this.updateValue(value);
    this.onChange(value);
    this.onTouched();
  }

  private updateValue(value: string): void {
    this.value = value;
    this.previewSrc = iconPreviewSrc(value);
    this.previewFailed = false;
    this.fileTooLarge = false;
  }
}
