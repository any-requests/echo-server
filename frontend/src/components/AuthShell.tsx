import React, { ReactNode, useEffect, useState } from 'react';
import { DatabaseOutlined, ScanOutlined, GlobalOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import GitHubBadge from './GitHubBadge';

// The site name is an operator setting; before login the console can only read
// it from the public badge endpoint (the same one that gives the repo URL), so
// a custom deployment does not keep showing the product's default name here.
const resolveSiteName = async (): Promise<string> => {
  try {
    const res = await fetch('/api/public/github');
    if (!res.ok) return '';
    const j = await res.json();
    return typeof j.site_name === 'string' ? j.site_name : '';
  } catch {
    return '';
  }
};

const AuthShell: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [siteName, setSiteName] = useState('Echo Server');
  useEffect(() => {
    let alive = true;
    resolveSiteName().then(n => { if (alive && n) setSiteName(n); });
    return () => { alive = false; };
  }, []);
  return (
  <div className="auth-page">
    {/* The repo badge appears on every screen, including the pre-login ones. */}
    <GitHubBadge />
    <section className="auth-brand">
      <div className="sider-brand" style={{ cursor: 'default' }}>
        <div className="brand-mark">E</div>
        <div className="brand-text">
          <strong>{siteName}</strong>
          <span>REQUEST INTELLIGENCE</span>
        </div>
      </div>

      <div>
        <h1>
          看清每一次连接，
          <br />
          而不只是请求。
        </h1>
        <p className="lead">
          完整的 TLS ClientHello、JA3 / JA4 指纹、HTTP 层特征、客户端识别与 IP 情报，
          集中在一个控制台里。
        </p>
        <ul className="auth-features">
          <li>
            <span className="f-icon"><ScanOutlined /></span>
            TLS / HTTP 指纹捕获与客户端识别
          </li>
          <li>
            <span className="f-icon"><GlobalOutlined /></span>
            ASN、地理位置与住宅代理判定
          </li>
          <li>
            <span className="f-icon"><DatabaseOutlined /></span>
            可自由串联的数据源与云端查询链路
          </li>
          <li>
            <span className="f-icon"><SafetyCertificateOutlined /></span>
            角色权限、账号体系与服务端只读保护
          </li>
        </ul>
      </div>

      <div className="auth-foot">{siteName} · 管理控制台</div>
    </section>

    <main className="auth-form-wrap">
      <div className="auth-card">{children}</div>
    </main>
  </div>
  );
};

export default AuthShell;
