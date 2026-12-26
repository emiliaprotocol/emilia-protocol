// SPDX-License-Identifier: Apache-2.0
import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import GateControlPlane from './GateControlPlane';

export const metadata: Metadata = discoveryMetadata({
  title: 'EMILIA Gate Control Plane | Enforcement, Witness, Settlement',
  description: 'Run the reference three-plane proof: executor enforcement, independent network observation, coverage, metering, and fail-closed settlement eligibility.',
  alternates: { canonical: '/gate/control-plane' },
});

export default function GateControlPlanePage() {
  return (
    <>
      <SiteNav activePage="Gate" />
      <GateControlPlane />
      <SiteFooter />
    </>
  );
}
