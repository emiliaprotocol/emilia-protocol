// SPDX-License-Identifier: Apache-2.0
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import css from '@/components/clearing/check.module.css';
import CheckPage from './CheckPage';

export default function Page() {
  return <div className={css.page}><SiteNav activePage="check" /><CheckPage /><SiteFooter /></div>;
}
