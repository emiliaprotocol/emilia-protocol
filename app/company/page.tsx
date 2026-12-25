// SPDX-License-Identifier: Apache-2.0
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import { styles } from '@/lib/tokens';
import CompanyPage from './CompanyPage';

export default function Page() {
  return <div style={styles.page}><SiteNav /><CompanyPage /><SiteFooter /></div>;
}
