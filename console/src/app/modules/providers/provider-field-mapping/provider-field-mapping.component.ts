import { Component, forwardRef } from '@angular/core';
import {
  AbstractControl,
  ControlValueAccessor,
  NG_VALIDATORS,
  NG_VALUE_ACCESSOR,
  ValidationErrors,
  Validator,
} from '@angular/forms';

import {
  cloneFieldMapping,
  emptyFieldMapping,
  FIELD_MAPPING_TARGETS,
  FieldMappingTarget,
  FieldMappingValue,
  fieldMappingValidator,
  hasEmailVerifiedConflict,
  MAX_PATH_LENGTH,
  MAX_PATHS_PER_TARGET,
} from './field-mapping';

@Component({
  selector: 'cnsl-provider-field-mapping',
  templateUrl: './provider-field-mapping.component.html',
  styleUrls: ['./provider-field-mapping.component.scss'],
  providers: [
    {
      provide: NG_VALUE_ACCESSOR,
      useExisting: forwardRef(() => ProviderFieldMappingComponent),
      multi: true,
    },
    {
      provide: NG_VALIDATORS,
      useExisting: forwardRef(() => ProviderFieldMappingComponent),
      multi: true,
    },
  ],
  standalone: false,
})
export class ProviderFieldMappingComponent implements ControlValueAccessor, Validator {
  public readonly targets = FIELD_MAPPING_TARGETS;
  public readonly maxPaths = MAX_PATHS_PER_TARGET;
  public readonly maxLength = MAX_PATH_LENGTH;

  public value: FieldMappingValue = emptyFieldMapping();
  public disabled: boolean = false;

  private onChange: (value: FieldMappingValue) => void = () => {};
  private onTouched: () => void = () => {};

  public i18nKey(target: FieldMappingTarget): string {
    return 'IDP.FIELDMAPPING.TARGETS.' + target.toUpperCase();
  }

  public addPath(target: FieldMappingTarget): void {
    if (this.disabled || this.value[target].length >= this.maxPaths) {
      return;
    }
    this.value[target] = [...this.value[target], ''];
    this.emit();
  }

  public removePath(target: FieldMappingTarget, index: number): void {
    if (this.disabled) {
      return;
    }
    this.value[target] = this.value[target].filter((_, i) => i !== index);
    this.emit();
  }

  public updatePath(target: FieldMappingTarget, index: number, event: Event): void {
    const path = (event.target as HTMLInputElement | null)?.value ?? '';
    this.value[target] = this.value[target].map((p, i) => (i === index ? path : p));
    this.emit();
  }

  public isPathTooLong(path: string): boolean {
    return path.trim().length > this.maxLength;
  }

  public get emailVerifiedConflict(): boolean {
    return hasEmailVerifiedConflict(this.value);
  }

  public writeValue(value: FieldMappingValue | null): void {
    this.value = cloneFieldMapping(value);
  }

  public registerOnChange(fn: (value: FieldMappingValue) => void): void {
    this.onChange = fn;
  }

  public registerOnTouched(fn: () => void): void {
    this.onTouched = fn;
  }

  public setDisabledState(isDisabled: boolean): void {
    this.disabled = isDisabled;
  }

  public validate(control: AbstractControl): ValidationErrors | null {
    return fieldMappingValidator(control);
  }

  private emit(): void {
    this.onChange(cloneFieldMapping(this.value));
    this.onTouched();
  }
}
