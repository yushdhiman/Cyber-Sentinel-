import { NavLink } from 'react-router-dom';
import './Navbar.css';

const navItems = [
  { to: '/', label: 'Dashboard' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/threat-intel', label: 'Threat Intel' },
  { to: '/assistant', label: 'Assistant' },
  { to: '/profile', label: 'Profile' },
];

export default function Navbar() {
  return (
    <nav className="site-navbar">
      <ul className="nav-list">
        {navItems.map((item) => (
          <li key={item.to} className="nav-item">
            <NavLink
              to={item.to}
              className={({ isActive }) => (isActive ? 'nav-link active' : 'nav-link')}
            >
              {item.label}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}
