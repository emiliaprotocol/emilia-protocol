// SPDX-License-Identifier: Apache-2.0
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import { styles } from '@/lib/tokens';
import AcceptPage from './AcceptPage';

export default function Page() {
  return <div style={styles.page}><SiteNav /><AcceptPage /><SiteFooter /></div>;
}
