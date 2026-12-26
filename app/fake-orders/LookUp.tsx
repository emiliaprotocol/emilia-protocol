'use client';
// SPDX-License-Identifier: Apache-2.0
// One field that hands a web address to the check page, in the # part, which no server sees.

import { useId, type FormEvent } from 'react';
import css from '@/components/home/site.module.css';
import { typedAddress } from './words';

export default function LookUp() {
  const id = useId();
  const go = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const address = typedAddress(event.currentTarget.querySelector('input')?.value ?? '');
    // A full page load on purpose: the check page reads the # part once, as it starts.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    if (address) window.location.assign(`/check#${address}`);
  };
  // The input has no name, so before the page runs, submitting only opens the check page and sends nothing typed.
  return (
    <form className={css.name} action="/check" onSubmit={go}>
      <label htmlFor={id}>Web address on the order</label>
      <div>
        <input id={id} type="text" required autoComplete="off" autoCapitalize="none" spellCheck={false} />
        <button type="submit" className={css.primary}>Look it up</button>
      </div>
    </form>
  );
}
