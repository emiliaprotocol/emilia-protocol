import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import EmiliaHome from '@/components/home/EmiliaHome';

export default function HomePage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="" />
      <main>
        <EmiliaHome />
      </main>
      <SiteFooter />
    </div>
  );
}
