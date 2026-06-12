import { useState, useEffect, useMemo } from 'react';
import {
  Shield,
  ShieldAlert,
  Terminal,
  Sliders,
  GitFork,
  Link,
  Users,
  Search,
  FileText,
  CheckCircle2,
  AlertTriangle,
  Activity,
  Wifi,
  WifiOff,
  Database,
  Plus,
  Trash2,
  RefreshCw,
  Play,
  Send,
  FileDown
} from 'lucide-react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
  Filler
} from 'chart.js';
import { Line, Bar, Doughnut } from 'react-chartjs-2';
import {
  mockAlerts as fallbackAlerts,
  mockLogPresets,
  defaultCorrelationRules as fallbackRules,
  mockEndpoints as fallbackEndpoints,
  mockSecurityGaps as fallbackGaps,
  attackPathRoot as initialAttackPath
} from './data/mockThreats';
import './App.css';

// Register ChartJS
ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
  Filler
);

const API_URL = 'http://localhost:5000/api';

function App() {
  // Global States
  const [activeTab, setActiveTab] = useState('dashboard');
  const [backendConnected, setBackendConnected] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);

  const [alerts, setAlerts] = useState(fallbackAlerts);
  const [selectedAlert, setSelectedAlert] = useState(fallbackAlerts[0]);
  
  const [correlationRules, setCorrelationRules] = useState(fallbackRules);
  const [endpoints, setEndpoints] = useState(fallbackEndpoints);
  const [securityGaps, setSecurityGaps] = useState(fallbackGaps);
  const [attackPath, setAttackPath] = useState(initialAttackPath);
  
  // Tab-specific States
  // 1. AI Log Analyzer
  const [logPresetKey, setLogPresetKey] = useState('');
  const [logInput, setLogInput] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [parsedResult, setParsedResult] = useState(null);

  // 2. Custom Rule creation
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleCondition, setNewRuleCondition] = useState('');
  const [newRuleAction, setNewRuleAction] = useState('');

  // 3. Collaboration Hub
  const [collabAlertId, setCollabAlertId] = useState(fallbackAlerts[0].id);
  const [ticketComments, setTicketComments] = useState({
    'TR-2026-9041': [
      { author: 'Alice Chen (Incident Lead)', timestamp: '14:30', text: 'Confirmed shadow copy deletion on HR-WS-09. Triggering network isolation protocols.' },
      { author: 'Bob Miller (SOC Analyst)', timestamp: '14:32', text: 'Checked host processes, found xm-payload.exe running in system32 folder. Network isolation command queued.' }
    ],
    'TR-2026-9042': [
      { author: 'Bob Miller (SOC Analyst)', timestamp: '14:18', text: 'Triggered Active Directory account lock for user jsmith.' },
      { author: 'Alice Chen (Incident Lead)', timestamp: '14:20', text: 'Notified HR team regarding unusual bulk select query activity from anomalous ISP location.' }
    ]
  });
  const [newComment, setNewComment] = useState('');
  const [reportPreview, setReportPreview] = useState(false);

  // Search Filter for Gaps
  const [gapSearch, setGapSearch] = useState('');

  // Sync data from Flask API
  const syncWithBackend = async (showSpinner = false) => {
    if (showSpinner) setIsSyncing(true);
    try {
      const statusRes = await fetch(`${API_URL}/status`);
      if (statusRes.ok) {
        setBackendConnected(true);

        // Fetch Threats
        const threatsRes = await fetch(`${API_URL}/threats`);
        const threatsData = await threatsRes.json();
        setAlerts(threatsData);
        
        // Fetch Endpoints
        const endpointsRes = await fetch(`${API_URL}/endpoints`);
        const endpointsData = await endpointsRes.json();
        setEndpoints(endpointsData);

        // Fetch Security Gaps
        const gapsRes = await fetch(`${API_URL}/gaps`);
        const gapsData = await gapsRes.json();
        setSecurityGaps(gapsData);

        // Fetch Correlation Rules
        const rulesRes = await fetch(`${API_URL}/rules`);
        const rulesData = await rulesRes.json();
        setCorrelationRules(rulesData);
      } else {
        setBackendConnected(false);
      }
    } catch (err) {
      setBackendConnected(false);
    } finally {
      if (showSpinner) setIsSyncing(false);
    }
  };

  // Poll server state on mount and every 12 seconds
  useEffect(() => {
    syncWithBackend();
    const interval = setInterval(() => {
      syncWithBackend();
    }, 12000);
    return () => clearInterval(interval);
  }, []);

  // Update selected alert if list changes
  useEffect(() => {
    if (alerts.length > 0) {
      setSelectedAlert(prev => {
        const stillExists = alerts.find(a => a.id === prev?.id);
        return stillExists ? stillExists : alerts[0];
      });
      // Sync comments target
      if (!alerts.find(a => a.id === collabAlertId)) {
        setCollabAlertId(alerts[0].id);
      }
    } else {
      setSelectedAlert(null);
    }
  }, [alerts]);

  // Adjust Attack Tree based on DB state
  useEffect(() => {
    // If CVE-2024-3400 is patched, set root to Mitigated
    const isRootPatched = securityGaps.find(g => g.cve === 'CVE-2024-3400')?.status === 'Patched';
    const isDbPatched = securityGaps.find(g => g.cve === 'CVE-2023-49103')?.status === 'Patched';
    
    setAttackPath(prev => {
      const updated = { ...prev, status: isRootPatched ? 'Mitigated' : 'Exploited' };
      updated.children = prev.children.map(child => {
        let childStatus = child.status;
        if (child.vulnerability.includes('jsmith')) {
          // Check if DB-ADMIN-01 is isolated
          const isDbIsolated = endpoints.find(e => e.name === 'DB-ADMIN-01')?.status === 'Isolated';
          childStatus = isDbIsolated ? 'Mitigated' : 'Active Alert';
        } else if (child.vulnerability.includes('CVE-2022-26923')) {
          const isDcPatched = securityGaps.find(g => g.cve === 'CVE-2022-26923')?.status === 'Patched';
          childStatus = isDcPatched ? 'Mitigated' : 'Threatened (Path Target)';
        }
        
        const updatedChildren = child.children.map(sub => {
          let subStatus = sub.status;
          if (sub.vulnerability.includes('CVE-2023-49103')) {
            subStatus = isDbPatched ? 'Mitigated' : 'Vulnerable';
          }
          return { ...sub, status: subStatus };
        });
        
        return { ...child, status: childStatus, children: updatedChildren };
      });
      return updated;
    });
  }, [securityGaps, endpoints]);

  // Dynamic calculations for Stats panel
  const activeAlertCount = useMemo(() => {
    return alerts.filter(a => a.status !== 'Resolved').length;
  }, [alerts]);

  const orgRiskScore = useMemo(() => {
    const activeEndpointsCount = endpoints.filter(e => e.status !== 'Healthy' && e.status !== 'Isolated').length;
    const patchGapsCount = securityGaps.filter(g => g.status === 'Vulnerable').length;
    const isolatedCount = endpoints.filter(e => e.status === 'Isolated').length;
    
    // Base organizational risk score formula
    let base = 25 + activeAlertCount * 8 + activeEndpointsCount * 8 + patchGapsCount * 6 - isolatedCount * 5;
    return Math.min(100, Math.max(10, base));
  }, [alerts, endpoints, securityGaps, activeAlertCount]);

  const securityStatus = useMemo(() => {
    if (orgRiskScore > 75) return { text: 'COMPROMISED', color: 'var(--accent-red)' };
    if (orgRiskScore > 45) return { text: 'HIGH RISK', color: 'var(--accent-orange)' };
    return { text: 'SECURE', color: 'var(--accent-green)' };
  }, [orgRiskScore]);

  // Chart Data calculations
  const categoryChartData = useMemo(() => {
    const counts = { Malware: 0, Phishing: 0, Ransomware: 0, 'Insider Threat': 0 };
    alerts.forEach(a => {
      if (counts[a.category] !== undefined) {
        counts[a.category]++;
      }
    });

    return {
      labels: Object.keys(counts),
      datasets: [
        {
          data: Object.values(counts),
          backgroundColor: [
            'rgba(0, 210, 255, 0.65)',
            'rgba(255, 209, 102, 0.65)',
            'rgba(255, 51, 102, 0.65)',
            'rgba(255, 159, 28, 0.65)'
          ],
          borderColor: [
            '#00d2ff',
            '#ffd166',
            '#ff3366',
            '#ff9f1c'
          ],
          borderWidth: 1.5
        }
      ]
    };
  }, [alerts]);

  const trafficChartData = useMemo(() => {
    return {
      labels: ['10:00', '10:45', '11:30', '12:15', '13:00', '13:45', '14:30'],
      datasets: [
        {
          fill: true,
          label: 'Normal Baseline (Gbps)',
          data: [1.2, 1.5, 1.8, 1.4, 1.6, 1.7, 1.5],
          borderColor: 'rgba(91, 103, 130, 0.5)',
          backgroundColor: 'rgba(91, 103, 130, 0.05)',
          tension: 0.4
        },
        {
          fill: true,
          label: 'Current Traffic Log (Gbps)',
          data: [1.3, 1.6, 2.9, 1.5, 1.7, 4.2, 1.6],
          borderColor: '#00d2ff',
          backgroundColor: 'rgba(0, 210, 255, 0.08)',
          tension: 0.4
        }
      ]
    };
  }, []);

  const trendChartData = useMemo(() => {
    return {
      labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
      datasets: [
        {
          label: 'Critical Alerts',
          data: [1, 2, 0, 3, 2, 1, alerts.filter(a => a.severity === 'Critical' && a.status !== 'Resolved').length],
          backgroundColor: '#ff3366',
          borderColor: '#ff3366',
          borderWidth: 1.5
        },
        {
          label: 'High/Medium Alerts',
          data: [4, 6, 8, 5, 6, 2, alerts.filter(a => (a.severity === 'High' || a.severity === 'Medium') && a.status !== 'Resolved').length],
          backgroundColor: '#ff9f1c',
          borderColor: '#ff9f1c',
          borderWidth: 1.5
        }
      ]
    };
  }, [alerts]);

  // Actions
  const handleAlertClick = (alert) => {
    setSelectedAlert(alert);
    setCollabAlertId(alert.id);
  };

  const handleUpdateStatus = async (id, newStatus) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/threats/${id}/status`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: newStatus })
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to update status on server:", err);
      }
    } else {
      // Local Fallback
      const updated = alerts.map(a => a.id === id ? { ...a, status: newStatus } : a);
      setAlerts(updated);
      if (selectedAlert && selectedAlert.id === id) {
        setSelectedAlert({ ...selectedAlert, status: newStatus });
      }
    }
  };

  const handleDeleteAlert = async (id) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/threats/${id}`, {
          method: 'DELETE'
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to delete alert on server:", err);
      }
    } else {
      // Local Fallback
      const filtered = alerts.filter(a => a.id !== id);
      setAlerts(filtered);
      if (selectedAlert && selectedAlert.id === id) {
        setSelectedAlert(filtered[0] || null);
      }
    }
  };

  const selectLogPreset = (key) => {
    setLogPresetKey(key);
    setLogInput(mockLogPresets[key] || '');
    setParsedResult(null);
  };

  const runLogAnalysis = async () => {
    if (!logInput.trim()) return;
    setIsAnalyzing(true);

    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/analyze/log`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ log_data: logInput })
        });
        if (res.ok) {
          const data = await res.json();
          // Map classification logic to frontend state variables
          setParsedResult({
            category: data.classifier.predicted_class,
            severity: data.derived_severity,
            confidence: data.classifier.confidence,
            description: data.classifier.explanation,
            iocs: data.extracted_iocs,
            tactics: data.classifier.predicted_class === 'Normal Traffic' ? [] : (
              data.classifier.predicted_class === 'Ransomware' ? ['T1486', 'T1490'] : (
                data.classifier.predicted_class === 'Malware' ? ['T1204.002', 'T1059.001'] : (
                  data.classifier.predicted_class === 'Insider Threat' ? ['T1114', 'T1048'] : ['T1566.002']
                )
              )
            ),
            probabilities: data.classifier.probabilities, // Real Random Forest probabilities
            anomaly: data.anomaly // Real Isolation Forest anomaly scores
          });
        }
      } catch (err) {
        console.error("Failed to analyze log on server:", err);
        setBackendConnected(false);
      } finally {
        setIsAnalyzing(false);
      }
    } else {
      // Local Fallback Simulation
      setTimeout(() => {
        setIsAnalyzing(false);
        let res = {
          category: 'Malware',
          severity: 'High',
          confidence: 94,
          description: 'Process update.exe spawned from command line and initiated connection to blacklisted IP.',
          iocs: { ips: ['82.102.23.114'], domains: [], hashes: ['f1c50b552d43e597c413e168a2d1844b'] },
          tactics: ['T1059.001 (PowerShell Script Execution)', 'T1204 (User Execution)']
        };

        if (logPresetKey === 'ransomware' || logInput.includes('vssadmin')) {
          res = {
            category: 'Ransomware',
            severity: 'Critical',
            confidence: 98,
            description: 'Shadow copy deletion bypass trigger followed by mass file extensions replacement.',
            iocs: { ips: ['185.220.101.4'], domains: [], hashes: [] },
            tactics: ['T1486 (Data Encrypted for Impact)', 'T1490 (Inhibit System Recovery)']
          };
        } else if (logPresetKey === 'phishing' || logInput.includes('microsoft-verify')) {
          res = {
            category: 'Phishing',
            severity: 'Medium',
            confidence: 89,
            description: 'Credential harvest landing page link distributed via spoofed Microsoft 365 sender.',
            iocs: { ips: [], domains: ['login.microsoft-verify-secures.com'], hashes: [] },
            tactics: ['T1566.002 (Phishing spearphishing link)']
          };
        } else if (logPresetKey === 'insider' || logInput.includes('jsmith')) {
          res = {
            category: 'Insider Threat',
            severity: 'High',
            confidence: 91,
            description: 'Bulk query on production ERP database off-hours followed by VPN upload activity.',
            iocs: { ips: ['103.88.22.45'], domains: ['filetransfer-direct.net'], hashes: [] },
            tactics: ['T1114 (Email/Database Collection)', 'T1048 (Alternative Protocol Exfiltration)']
          };
        }
        setParsedResult(res);
      }, 800);
    }
  };

  const promoteParsedToAlert = async () => {
    if (!parsedResult) return;
    const newId = `TR-2026-${Math.floor(1000 + Math.random() * 9000)}`;
    const newAlert = {
      id: newId,
      timestamp: new Date().toISOString(),
      category: parsedResult.category,
      severity: parsedResult.severity,
      status: 'New',
      assignedTo: 'Unassigned',
      description: parsedResult.description,
      source: parsedResult.iocs.ips[0] || parsedResult.iocs.domains[0] || 'Unknown Log Source',
      target: 'Internal Server Node',
      iocs: parsedResult.iocs,
      tactics: parsedResult.tactics,
      details: `Alert promoted dynamically from user-submitted logs. Source Log Data:\n\n${logInput}`
    };

    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/threats`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(newAlert)
        });
        if (res.ok) {
          setParsedResult(null);
          setLogInput('');
          setLogPresetKey('');
          syncWithBackend();
          setActiveTab('dashboard');
        }
      } catch (err) {
        console.error("Failed to promote threat to server:", err);
      }
    } else {
      // Local Fallback
      setAlerts([newAlert, ...alerts]);
      setSelectedAlert(newAlert);
      setCollabAlertId(newId);
      setParsedResult(null);
      setLogInput('');
      setLogPresetKey('');
      setActiveTab('dashboard');
    }
  };

  // Rule creation
  const handleCreateRule = async (e) => {
    e.preventDefault();
    if (!newRuleName || !newRuleCondition) return;

    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/rules`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: newRuleName,
            triggerCondition: newRuleCondition,
            action: newRuleAction || 'Alert SOC Team'
          })
        });
        if (res.ok) {
          setNewRuleName('');
          setNewRuleCondition('');
          setNewRuleAction('');
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to create correlation rule on server:", err);
      }
    } else {
      const newRule = {
        id: `CR-${correlationRules.length + 1}`,
        name: newRuleName,
        triggerCondition: newRuleCondition,
        action: newRuleAction || 'Alert Security Team',
        enabled: true
      };
      setCorrelationRules([...correlationRules, newRule]);
      setNewRuleName('');
      setNewRuleCondition('');
      setNewRuleAction('');
    }
  };

  const handleToggleRule = async (id) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/rules/${id}/toggle`, {
          method: 'PUT'
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to toggle rule on server:", err);
      }
    } else {
      const updated = correlationRules.map(r => {
        if (r.id === id) return { ...r, enabled: !r.enabled };
        return r;
      });
      setCorrelationRules(updated);
    }
  };

  const handleDeleteRule = async (id) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/rules/${id}`, {
          method: 'DELETE'
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to delete rule on server:", err);
      }
    } else {
      setCorrelationRules(correlationRules.filter(r => r.id !== id));
    }
  };

  // Patching vulnerability gaps
  const handlePatchGap = async (cve) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/gaps/${cve}/patch`, {
          method: 'PUT'
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to patch CVE on server:", err);
      }
    } else {
      // Local Fallback
      const updated = securityGaps.map(g => {
        if (g.cve === cve) return { ...g, status: 'Patched' };
        return g;
      });
      setSecurityGaps(updated);
    }
  };

  // Isolate Endpoint Toggle
  const handleToggleIsolation = async (endpointId) => {
    if (backendConnected) {
      try {
        const res = await fetch(`${API_URL}/endpoints/${endpointId}/isolate`, {
          method: 'PUT'
        });
        if (res.ok) {
          syncWithBackend();
        }
      } catch (err) {
        console.error("Failed to toggle EDR isolation on server:", err);
      }
    } else {
      // Local Fallback
      const updated = endpoints.map(e => {
        if (e.id === endpointId) {
          const newStatus = e.status === 'Isolated' ? 'Healthy' : 'Isolated';
          const newRisk = newStatus === 'Isolated' ? 0 : (e.name === 'HR-WS-09' ? 95 : 75);
          return { ...e, status: newStatus, riskScore: newRisk };
        }
        return e;
      });
      setEndpoints(updated);
    }
  };

  // Add collaboration comment
  const handleAddComment = (e) => {
    e.preventDefault();
    if (!newComment.trim()) return;
    const currentComments = ticketComments[collabAlertId] || [];
    const updatedComments = [
      ...currentComments,
      {
        author: 'SOC Analyst (Guest)',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        text: newComment
      }
    ];
    setTicketComments({
      ...ticketComments,
      [collabAlertId]: updatedComments
    });
    setNewComment('');
  };

  // Generate CLI commands based on firewall selection
  const currentFirewallIP = selectedAlert?.iocs?.ips?.[0] || '192.168.10.45';
  const firewallCommands = {
    paloalto: `set rulebase security rules BLOCK_THREAT_IP from trust to untrust source ${currentFirewallIP} destination any service any action deny`,
    cisco: `access-list outside_access_in line 1 deny ip host ${currentFirewallIP} any\nclear local-host ${currentFirewallIP}`,
    iptables: `iptables -I INPUT -s ${currentFirewallIP} -j DROP\niptables -I FORWARD -s ${currentFirewallIP} -j DROP`
  };

  // Filter gaps
  const filteredGaps = securityGaps.filter(g => 
    g.cve.toLowerCase().includes(gapSearch.toLowerCase()) ||
    g.system.toLowerCase().includes(gapSearch.toLowerCase())
  );

  const activeCollabAlert = alerts.find(a => a.id === collabAlertId) || selectedAlert || alerts[0];

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div className="logo-container">
          <Shield className="logo-icon" size={28} />
          <span className="logo-text">Aegis ThreatIntel</span>
        </div>

        <nav className="nav-menu">
          <li
            className={`nav-item ${activeTab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setActiveTab('dashboard')}
          >
            <Activity className="nav-item-icon" />
            Command Center
          </li>
          <li
            className={`nav-item ${activeTab === 'analyzer' ? 'active' : ''}`}
            onClick={() => setActiveTab('analyzer')}
          >
            <Terminal className="nav-item-icon" />
            AI Log Analyzer
          </li>
          <li
            className={`nav-item ${activeTab === 'correlation' ? 'active' : ''}`}
            onClick={() => setActiveTab('correlation')}
          >
            <Sliders className="nav-item-icon" />
            Feeds & Correlation
          </li>
          <li
            className={`nav-item ${activeTab === 'predictive' ? 'active' : ''}`}
            onClick={() => setActiveTab('predictive')}
          >
            <GitFork className="nav-item-icon" />
            Predictive Risk
          </li>
          <li
            className={`nav-item ${activeTab === 'integration' ? 'active' : ''}`}
            onClick={() => setActiveTab('integration')}
          >
            <Link className="nav-item-icon" />
            Infrastructure Integrations
          </li>
          <li
            className={`nav-item ${activeTab === 'collaboration' ? 'active' : ''}`}
            onClick={() => setActiveTab('collaboration')}
          >
            <Users className="nav-item-icon" />
            Collaboration Workspace
          </li>
        </nav>

        <div className="sidebar-footer">
          <div className="system-status">
            <span className="status-dot active"></span>
            <span>AI Models Live (v12)</span>
          </div>
          <div className="system-status">
            <Database size={14} className="nav-item-icon" />
            <span>Feeds Connected: 4/4</span>
          </div>
        </div>
      </aside>

      {/* Main Panel */}
      <main className="main-content app-fade-in">
        {/* Top Header Row */}
        <div className="header-row">
          <div className="header-title">
            <h1 style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              AI Threat Intelligence Console
              <button 
                onClick={() => syncWithBackend(true)} 
                title="Refresh and sync data with Flask server"
                style={{ background: 'transparent', border: 'none', color: 'var(--accent-blue)', cursor: 'pointer', display: 'inline-flex', alignSelf: 'center' }}
                disabled={isSyncing}
              >
                <RefreshCw size={18} className={isSyncing ? 'status-dot active' : ''} />
              </button>
            </h1>
            <span className="header-subtitle">Continuous machine learning network audits & compromise indicators detection</span>
          </div>
          
          <div style={{ display: 'flex', gap: '24px', alignItems: 'center' }}>
            {/* Live Connection status badge */}
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <div style={{ textAlign: 'right' }}>
                <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>INTELLIGENCE PIPELINE</div>
                <div style={{ fontSize: '0.8rem', fontWeight: '700', color: backendConnected ? 'var(--accent-green)' : 'var(--accent-orange)', fontFamily: 'var(--font-mono)' }}>
                  {backendConnected ? 'LIVE BACKEND' : 'LOCAL SANDBOX'}
                </div>
              </div>
              <div style={{
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                backgroundColor: backendConnected ? 'var(--accent-green)' : 'var(--accent-orange)',
                boxShadow: `0 0 8px ${backendConnected ? 'var(--accent-green)' : 'var(--accent-orange)'}`,
                animation: 'pulse 2s infinite'
              }}></div>
            </div>

            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <div style={{ textAlign: 'right' }}>
                <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>SYSTEM THREAT STATUS</div>
                <div style={{ fontSize: '0.8rem', fontWeight: '700', color: securityStatus.color, letterSpacing: '0.05em' }}>
                  {securityStatus.text}
                </div>
              </div>
              <div style={{
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                backgroundColor: securityStatus.color,
                boxShadow: `0 0 8px ${securityStatus.color}`
              }}></div>
            </div>
          </div>
        </div>

        {/* Dynamic Tab Content */}

        {/* Tab 1: COMMAND CENTER (Dashboard) */}
        {activeTab === 'dashboard' && (
          <div>
            {/* Stat Gauges */}
            <div className="dashboard-grid-3">
              <div className="cyber-card gauge-card">
                <div className="gauge-info">
                  <h3>Active Incident Feeds</h3>
                  <div className="gauge-value">{activeAlertCount}</div>
                </div>
                <div className="gauge-icon red">
                  <ShieldAlert size={24} />
                </div>
              </div>

              <div className="cyber-card gauge-card">
                <div className="gauge-info">
                  <h3>Organization Risk Exposure</h3>
                  <div className="gauge-value">{orgRiskScore}%</div>
                </div>
                <div className="gauge-icon orange">
                  <AlertTriangle size={24} />
                </div>
              </div>

              <div className="cyber-card gauge-card">
                <div className="gauge-info">
                  <h3>Unpatched Security Gaps</h3>
                  <div className="gauge-value">
                    {securityGaps.filter(g => g.status === 'Vulnerable').length}
                  </div>
                </div>
                <div className="gauge-icon blue">
                  <Sliders size={24} />
                </div>
              </div>
            </div>

            {/* Dashboard Graphs & Alert feed */}
            <div className="dashboard-grid-2">
              {/* Alert Feed List */}
              <div className="cyber-card">
                <div className="cyber-card-title">
                  <Activity size={18} /> Live Threat Aggregator Feed
                </div>
                <div className="alerts-list">
                  {alerts.map(alert => (
                    <div
                      key={alert.id}
                      className={`alert-item ${alert.severity.toLowerCase()} ${selectedAlert?.id === alert.id ? 'active' : ''}`}
                      onClick={() => handleAlertClick(alert)}
                    >
                      <div className="alert-meta">
                        <span>{alert.id}</span>
                        <span className={`badge ${alert.severity.toLowerCase()}`}>{alert.severity}</span>
                      </div>
                      <div className="alert-desc">{alert.description}</div>
                      <div className="alert-source">
                        <span className="badge status-new" style={{ padding: '2px 6px', fontSize: '0.65rem' }}>{alert.category}</span>
                        <span>Source: {alert.source}</span>
                        <span style={{ marginLeft: 'auto', color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                          {alert.timestamp.includes('T') ? new Date(alert.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : alert.timestamp}
                        </span>
                      </div>
                    </div>
                  ))}
                  {alerts.length === 0 && (
                    <div style={{ textAlign: 'center', padding: '40px', color: 'var(--text-muted)' }}>
                      No active threats logged. Clean system state.
                    </div>
                  )}
                </div>
              </div>

              {/* Alert details side pane */}
              <div className="cyber-card">
                <div className="cyber-card-title">
                  <ShieldAlert size={18} /> Threat Incident Details
                </div>
                {selectedAlert ? (
                  <div className="details-panel">
                    <div className="details-header">
                      <h3>{selectedAlert.id} - {selectedAlert.category}</h3>
                      <span className={`badge status-${selectedAlert.status.toLowerCase().replace(' ', '')}`}>
                        {selectedAlert.status}
                      </span>
                    </div>

                    <div className="details-row">
                      <div className="details-label">Assigned:</div>
                      <div className="details-value">{selectedAlert.assignedTo}</div>
                    </div>
                    <div className="details-row">
                      <div className="details-label">Target:</div>
                      <div className="details-value">{selectedAlert.target}</div>
                    </div>
                    <div className="details-row">
                      <div className="details-label">Source:</div>
                      <div className="details-value">{selectedAlert.source}</div>
                    </div>

                    <div style={{ marginTop: '8px' }}>
                      <div className="details-label" style={{ marginBottom: '6px' }}>Extracted IOCs:</div>
                      <div className="details-block">
                        {selectedAlert.iocs.ips.length > 0 && <div>IPs: {selectedAlert.iocs.ips.join(', ')}</div>}
                        {selectedAlert.iocs.domains.length > 0 && <div>Domains: {selectedAlert.iocs.domains.join(', ')}</div>}
                        {selectedAlert.iocs.hashes.length > 0 && <div>File Hash: {selectedAlert.iocs.hashes.join(', ')}</div>}
                        {selectedAlert.iocs.ips.length === 0 && selectedAlert.iocs.domains.length === 0 && selectedAlert.iocs.hashes.length === 0 && (
                          <span style={{ color: 'var(--text-muted)' }}>No IOC pointers extracted</span>
                        )}
                      </div>
                    </div>

                    <div style={{ marginTop: '8px' }}>
                      <div className="details-label" style={{ marginBottom: '6px' }}>Tactics (MITRE):</div>
                      <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                        {selectedAlert.tactics.map((tac, idx) => (
                          <span key={idx} style={{
                            fontSize: '0.75rem',
                            padding: '3px 8px',
                            background: 'rgba(255, 255, 255, 0.05)',
                            border: '1px solid var(--border-color)',
                            borderRadius: '4px',
                            color: 'var(--text-primary)'
                          }}>
                            {tac}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div style={{ marginTop: '8px' }}>
                      <div className="details-label" style={{ marginBottom: '6px' }}>Full Chronological Analysis:</div>
                      <div className="details-block" style={{ fontSize: '0.8rem', maxHeight: '120px', overflowY: 'auto' }}>
                        {selectedAlert.details}
                      </div>
                    </div>

                    {/* Quick actions */}
                    <div style={{ display: 'flex', gap: '10px', marginTop: '10px' }}>
                      {selectedAlert.status !== 'Resolved' && (
                        <button
                          className="cyber-button"
                          style={{ flexGrow: 1 }}
                          onClick={() => handleUpdateStatus(selectedAlert.id, 'Resolved')}
                        >
                          <CheckCircle2 size={16} /> Resolve Threat
                        </button>
                      )}
                      <button
                        className="cyber-button danger"
                        onClick={() => handleDeleteAlert(selectedAlert.id)}
                        title="Delete log"
                      >
                        <Trash2 size={16} />
                      </button>
                    </div>
                  </div>
                ) : (
                  <div style={{ textAlign: 'center', padding: '40px', color: 'var(--text-muted)' }}>
                    Select an alert to view structural correlation insights
                  </div>
                )}
              </div>
            </div>

            {/* Graphics Row */}
            <div className="dashboard-grid-3">
              <div className="cyber-card" style={{ height: '320px' }}>
                <div className="cyber-card-title">Threat Categories Breakdown</div>
                <div className="chart-container">
                  <Doughnut
                    data={categoryChartData}
                    options={{
                      responsive: true,
                      maintainAspectRatio: false,
                      plugins: {
                        legend: { position: 'bottom', labels: { color: '#8b9bb4', boxWidth: 12 } }
                      }
                    }}
                  />
                </div>
              </div>

              <div className="cyber-card" style={{ height: '320px', gridColumn: 'span 2' }}>
                <div className="cyber-card-title">Network Anomaly Log (Past 8 Hours)</div>
                <div className="chart-container">
                  <Line
                    data={trafficChartData}
                    options={{
                      responsive: true,
                      maintainAspectRatio: false,
                      scales: {
                        x: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#8b9bb4' } },
                        y: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#8b9bb4' } }
                      },
                      plugins: {
                        legend: { position: 'top', labels: { color: '#8b9bb4' } }
                      }
                    }}
                  />
                </div>
              </div>
            </div>

            <div className="dashboard-grid-1-2">
              <div className="cyber-card" style={{ height: '320px' }}>
                <div className="cyber-card-title">Host Risk Exposure Metrics</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '14px', marginTop: '10px' }}>
                  {endpoints.slice(0, 4).map(e => (
                    <div key={e.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.9rem', color: 'var(--text-primary)' }}>{e.name}</span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <div style={{
                          width: '100px',
                          height: '6px',
                          background: 'rgba(255,255,255,0.05)',
                          borderRadius: '3px',
                          overflow: 'hidden'
                        }}>
                          <div style={{
                            width: `${e.riskScore}%`,
                            height: '100%',
                            background: e.riskScore > 80 ? 'var(--accent-red)' : (e.riskScore > 40 ? 'var(--accent-orange)' : 'var(--accent-green)')
                          }}></div>
                        </div>
                        <span style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>{e.riskScore}%</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="cyber-card" style={{ height: '320px' }}>
                <div className="cyber-card-title">Severity Alert Trends</div>
                <div className="chart-container">
                  <Bar
                    data={trendChartData}
                    options={{
                      responsive: true,
                      maintainAspectRatio: false,
                      scales: {
                        x: { stacked: true, grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#8b9bb4' } },
                        y: { stacked: true, grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#8b9bb4' } }
                      },
                      plugins: {
                        legend: { position: 'top', labels: { color: '#8b9bb4' } }
                      }
                    }}
                  />
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Tab 2: AI LOG ANALYZER */}
        {activeTab === 'analyzer' && (
          <div className="dashboard-grid-2">
            <div className="cyber-card">
              <div className="cyber-card-title">
                <Terminal size={18} /> Interactive AI Parsing Console
              </div>
              <p style={{ fontSize: '0.9rem', marginBottom: '20px', color: 'var(--text-secondary)' }}>
                Select a threat log template preset below or paste your raw SIEM logs / Windows auditing outputs to parse for indicators of compromise and malicious signatures.
              </p>

              <div className="presets-container">
                <button
                  className={`preset-pill ${logPresetKey === 'malware' ? 'active' : ''}`}
                  onClick={() => selectLogPreset('malware')}
                >
                  Malware Process Log
                </button>
                <button
                  className={`preset-pill ${logPresetKey === 'phishing' ? 'active' : ''}`}
                  onClick={() => selectLogPreset('phishing')}
                >
                  Phishing Header Log
                </button>
                <button
                  className={`preset-pill ${logPresetKey === 'ransomware' ? 'active' : ''}`}
                  onClick={() => selectLogPreset('ransomware')}
                >
                  Ransomware Vssadmin Execution
                </button>
                <button
                  className={`preset-pill ${logPresetKey === 'insider' ? 'active' : ''}`}
                  onClick={() => selectLogPreset('insider')}
                >
                  Insider Database Exfil Log
                </button>
              </div>

              <textarea
                className="log-textarea"
                placeholder="Paste Raw Log Data Here..."
                value={logInput}
                onChange={(e) => setLogInput(e.target.value)}
              />

              <div style={{ marginTop: '16px', display: 'flex', gap: '10px' }}>
                <button
                  className="cyber-button"
                  disabled={isAnalyzing || !logInput}
                  onClick={runLogAnalysis}
                >
                  {isAnalyzing ? (
                    <>
                      <RefreshCw className="status-dot active nav-item-icon" /> Analyzing logs...
                    </>
                  ) : (
                    <>
                      <Play size={16} /> Run AI Threat Classification
                    </>
                  )}
                </button>
                <button
                  className="preset-pill"
                  onClick={() => { setLogInput(''); setParsedResult(null); setLogPresetKey(''); }}
                >
                  Clear Console
                </button>
              </div>
            </div>

            {/* AI Output results Panel */}
            <div className="cyber-card">
              <div className="cyber-card-title">
                <Shield size={18} /> Model Classification Results
              </div>
              {parsedResult ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border-color)', paddingBottom: '10px' }}>
                    <div>
                      <span className="result-label">Identified Threat Category</span>
                      <h3>{parsedResult.category}</h3>
                    </div>
                    <div style={{ textAlign: 'right' }}>
                      <span className="result-label">Confidence Rating</span>
                      <div style={{ color: 'var(--accent-blue)', fontWeight: '700', fontSize: '1.25rem', fontFamily: 'var(--font-mono)' }}>
                        {parsedResult.confidence}%
                      </div>
                    </div>
                  </div>

                  {/* Dynamic scikit-learn probabilities visualization */}
                  {parsedResult.probabilities && (
                    <div style={{ background: 'rgba(255,255,255,0.02)', padding: '12px', borderRadius: '6px', border: '1px solid var(--border-color)' }}>
                      <span className="result-label" style={{ marginBottom: '8px', display: 'block' }}>Random Forest Class Probabilities</span>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                        {Object.entries(parsedResult.probabilities).map(([className, percentage]) => (
                          <div key={className} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                            <span style={{ fontSize: '0.8rem', color: className === parsedResult.category ? 'var(--text-primary)' : 'var(--text-muted)', fontWeight: className === parsedResult.category ? '600' : '400' }}>
                              {className}
                            </span>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                              <div style={{ width: '120px', height: '5px', background: 'rgba(255,255,255,0.04)', borderRadius: '2px', overflow: 'hidden' }}>
                                <div style={{
                                  width: `${percentage}%`,
                                  height: '100%',
                                  background: className === 'Normal Traffic' ? 'var(--accent-green)' : (className === parsedResult.category ? 'var(--accent-blue)' : 'var(--text-muted)')
                                }}></div>
                              </div>
                              <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', minWidth: '35px', textAlign: 'right' }}>
                                {percentage}%
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Anomaly detection result (Isolation Forest) */}
                  {parsedResult.anomaly && (
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: parsedResult.anomaly.is_anomaly ? 'rgba(255,51,102,0.08)' : 'rgba(46,196,182,0.08)', padding: '12px', borderRadius: '6px', border: `1px solid ${parsedResult.anomaly.is_anomaly ? 'var(--accent-red)' : 'var(--accent-green)'}` }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', uppercase: 'true' }}>ISOLATION FOREST PIPELINE</div>
                        <h4 style={{ color: parsedResult.anomaly.is_anomaly ? 'var(--accent-red)' : 'var(--accent-green)', display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.95rem', marginTop: '2px' }}>
                          {parsedResult.anomaly.is_anomaly ? <AlertTriangle size={14} /> : <CheckCircle2 size={14} />}
                          {parsedResult.anomaly.is_anomaly ? 'ANOMALOUS ACTIVITY' : 'NORMAL TRAFFIC PROFILE'}
                        </h4>
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '4px', maxWidth: '280px' }}>
                          {parsedResult.anomaly.reasons}
                        </div>
                      </div>
                      <div style={{ textAlign: 'right' }}>
                        <span className="result-label">Outlier Score</span>
                        <div style={{ fontSize: '1.1rem', fontWeight: '700', fontFamily: 'var(--font-mono)', color: parsedResult.anomaly.is_anomaly ? 'var(--accent-red)' : 'var(--accent-green)' }}>
                          {parsedResult.anomaly.anomaly_score}%
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="log-analysis-results">
                    <div className="result-item">
                      <span className="result-label">Threat Severity Level</span>
                      <div>
                        <span className={`badge ${parsedResult.severity.toLowerCase()}`}>
                          {parsedResult.severity}
                        </span>
                      </div>
                    </div>

                    <div className="result-item">
                      <span className="result-label">Extracted Vectors (MITRE)</span>
                      <div style={{ display: 'flex', gap: '4px', flexDirection: 'column', marginTop: '4px' }}>
                        {parsedResult.tactics.map((t, idx) => (
                          <span key={idx} style={{ fontSize: '0.75rem', color: 'var(--text-primary)' }}>• {t}</span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div>
                    <span className="result-label">Extracted Threat Indicators (IOCs)</span>
                    <div className="details-block" style={{ marginTop: '6px' }}>
                      {parsedResult.iocs.ips.length > 0 && (
                        <div><strong>IP Address Target:</strong> {parsedResult.iocs.ips.join(', ')}</div>
                      )}
                      {parsedResult.iocs.domains.length > 0 && (
                        <div><strong>Malicious Domain:</strong> {parsedResult.iocs.domains.join(', ')}</div>
                      )}
                      {parsedResult.iocs.hashes.length > 0 && (
                        <div><strong>File Cryptographic Hash:</strong> <span style={{ wordBreak: 'break-all' }}>{parsedResult.iocs.hashes.join(', ')}</span></div>
                      )}
                      {parsedResult.iocs.ips.length === 0 && parsedResult.iocs.domains.length === 0 && parsedResult.iocs.hashes.length === 0 && (
                        <span style={{ color: 'var(--text-muted)' }}>No IOC fields matching structural database</span>
                      )}
                    </div>
                  </div>

                  <div>
                    <span className="result-label">Behavioral Description</span>
                    <p style={{ fontSize: '0.9rem', color: 'var(--text-primary)', marginTop: '4px' }}>
                      {parsedResult.description}
                    </p>
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '12px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ fontSize: '0.80rem', color: 'var(--text-muted)' }}>
                      Would you like to promote this parsed audit to the Live Threat Aggregator feed?
                    </div>
                    <button className="cyber-button" onClick={promoteParsedToAlert} disabled={parsedResult.category === 'Normal Traffic'}>
                      <Plus size={16} /> Promote to Active System Alert
                    </button>
                  </div>
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: '80px 20px', color: 'var(--text-muted)' }}>
                  <Terminal size={48} style={{ margin: '0 auto 16px', opacity: 0.2 }} />
                  Waiting for Log classification triggers...
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab 3: FEEDS & CORRELATION RULES */}
        {activeTab === 'correlation' && (
          <div>
            {/* Feeds connection overview */}
            <div className="cyber-card" style={{ marginBottom: '24px' }}>
              <div className="cyber-card-title">
                <Database size={18} /> External Aggregation Feeds Configuration
              </div>
              <div className="dashboard-grid-3" style={{ marginTop: '16px' }}>
                <div style={{ background: 'rgba(0,0,0,0.2)', padding: '14px', borderRadius: '6px', border: '1px solid var(--border-color)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontWeight: '600', color: '#fff' }}>OSINT Feeds</span>
                    <span className="badge low" style={{ fontSize: '0.65rem' }}>CONNECTED</span>
                  </div>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Scrapes AlienVault OTX, MISP Sharing Communities, and CISA bulletins.</span>
                </div>

                <div style={{ background: 'rgba(0,0,0,0.2)', padding: '14px', borderRadius: '6px', border: '1px solid var(--border-color)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontWeight: '600', color: '#fff' }}>Dark Web Forums</span>
                    <span className="badge low" style={{ fontSize: '0.65rem' }}>CONNECTED</span>
                  </div>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Indexes hacker leak forums, Tor paste services, and credential listings.</span>
                </div>

                <div style={{ background: 'rgba(0,0,0,0.2)', padding: '14px', borderRadius: '6px', border: '1px solid var(--border-color)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontWeight: '600', color: '#fff' }}>Internal Security Logs</span>
                    <span className="badge low" style={{ fontSize: '0.65rem' }}>CONNECTED</span>
                  </div>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Aggregates firewall traffic logs, Syslogs, and endpoint telemetry.</span>
                </div>
              </div>
            </div>

            <div className="dashboard-grid-2">
              {/* Correlation rules database */}
              <div className="cyber-card">
                <div className="cyber-card-title">
                  <Sliders size={18} /> Active Correlation Rules
                </div>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                  Correlation rules link events from distinct systems (e.g. firewalls and EDR agents) to form high-fidelity triggers.
                </p>

                <div className="cyber-table-container">
                  <table className="cyber-table">
                    <thead>
                      <tr>
                        <th>Rule ID</th>
                        <th>Name</th>
                        <th>Condition Matcher</th>
                        <th>Active</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {correlationRules.map(rule => (
                        <tr key={rule.id}>
                          <td>{rule.id}</td>
                          <td>
                            <div style={{ fontWeight: '600', color: '#fff' }}>{rule.name}</div>
                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Response: {rule.action}</div>
                          </td>
                          <td style={{ fontSize: '0.8rem', color: 'var(--accent-blue)' }}>{rule.triggerCondition}</td>
                          <td>
                            <label className="switch">
                              <input
                                type="checkbox"
                                checked={rule.enabled}
                                onChange={() => handleToggleRule(rule.id)}
                              />
                              <span className="slider"></span>
                            </label>
                          </td>
                          <td>
                            <button
                              onClick={() => handleDeleteRule(rule.id)}
                              style={{ background: 'transparent', border: 'none', color: 'var(--accent-red)', cursor: 'pointer' }}
                            >
                              <Trash2 size={16} />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Add Custom Correlation Rule */}
              <div className="cyber-card">
                <div className="cyber-card-title">
                  <Plus size={18} /> Construct Custom Rule
                </div>
                <form onSubmit={handleCreateRule} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                  <div className="form-group">
                    <label>Rule Identifier Name</label>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="e.g. Malicious EXE Inbound to DB"
                      value={newRuleName}
                      onChange={(e) => setNewRuleName(e.target.value)}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label>Trigger Condition Logic (AND / OR)</label>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="e.g. Email attachment EXE AND Endpoint process run"
                      value={newRuleCondition}
                      onChange={(e) => setNewRuleCondition(e.target.value)}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label>Incident Mitigation Action</label>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="e.g. Isolate host endpoint, alert slack"
                      value={newRuleAction}
                      onChange={(e) => setNewRuleAction(e.target.value)}
                    />
                  </div>

                  <button type="submit" className="cyber-button" style={{ marginTop: '10px' }}>
                    <Plus size={16} /> Add Correlation Rule
                  </button>
                </form>
              </div>
            </div>
          </div>
        )}

        {/* Tab 4: PREDICTIVE RISK & ATTACK PATHS */}
        {activeTab === 'predictive' && (
          <div>
            <div className="dashboard-grid-1-2">
              {/* Security Gaps and vulnerability database */}
              <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column' }}>
                <div className="cyber-card-title">
                  <AlertTriangle size={18} /> Network Gaps & CVEs
                </div>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                  Unpatched CVE vulnerabilities present on internal systems. Resolving these blocks simulated hacker lateral movement.
                </p>

                <div style={{ position: 'relative', marginBottom: '16px' }}>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="Search by CVE or hostname..."
                    value={gapSearch}
                    onChange={(e) => setGapSearch(e.target.value)}
                    style={{ paddingLeft: '36px' }}
                  />
                  <Search size={16} style={{ position: 'absolute', left: '12px', top: '12px', color: 'var(--text-muted)' }} />
                </div>

                <div className="cyber-table-container" style={{ flexGrow: 1 }}>
                  <table className="cyber-table" style={{ fontSize: '0.85rem' }}>
                    <thead>
                      <tr>
                        <th>CVE</th>
                        <th>Affected Asset</th>
                        <th>CVSS</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredGaps.map(gap => (
                        <tr key={gap.cve}>
                          <td>
                            <div style={{ fontWeight: '600', color: '#fff' }}>{gap.cve}</div>
                          </td>
                          <td style={{ fontSize: '0.75rem' }}>{gap.system}</td>
                          <td style={{
                            color: gap.cvss > 9.0 ? 'var(--accent-red)' : 'var(--accent-orange)',
                            fontWeight: '600'
                          }}>{gap.cvss}</td>
                          <td>
                            {gap.status === 'Vulnerable' ? (
                              <button
                                className="badge critical"
                                style={{ border: '1px solid rgba(255,51,102,0.4)', cursor: 'pointer' }}
                                onClick={() => handlePatchGap(gap.cve)}
                              >
                                VULNERABLE
                              </button>
                            ) : (
                              <span className="badge low">PATCHED</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Interactive Attack Path visualizer */}
              <div className="cyber-card">
                <div className="cyber-card-title">
                  <GitFork size={18} /> Predictive Attack Vectors Graph
                </div>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '20px' }}>
                  Based on security logs and unpatched configurations, this shows how an threat actor could escalate privileges across network boundaries.
                </p>

                {/* Recursive tree renderer */}
                <div className="attack-tree-root" style={{ margin: '20px 0' }}>
                  {/* Web front (Root) */}
                  <div className={`tree-node ${attackPath.status.toLowerCase().replace(' ', '')}`}>
                    <div className="tree-node-title">{attackPath.name}</div>
                    <div className="tree-node-vuln">{attackPath.vulnerability}</div>
                    <span className={`badge ${attackPath.status === 'Mitigated' ? 'low' : 'critical'}`} style={{ fontSize: '0.6rem', marginTop: '6px' }}>
                      {attackPath.status}
                    </span>
                  </div>

                  {attackPath.children && attackPath.children.length > 0 && (
                    <>
                      <div className="tree-arrow"></div>
                      <div className="tree-branches">
                        {attackPath.children.map((child, idx) => (
                          <div key={idx} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                            <div className={`tree-node ${child.status.toLowerCase().replace(' ', '')}`}>
                              <div className="tree-node-title">{child.name}</div>
                              <div className="tree-node-vuln">{child.vulnerability}</div>
                              <span className={`badge ${child.status === 'Mitigated' ? 'low' : (child.status === 'Active Alert' ? 'high' : 'medium')}`} style={{ fontSize: '0.6rem', marginTop: '6px' }}>
                                {child.status}
                              </span>
                            </div>

                            {child.children && child.children.length > 0 && (
                              <>
                                <div className="tree-arrow"></div>
                                <div className="tree-branches">
                                  {child.children.map((sub, sIdx) => (
                                    <div key={sIdx} className={`tree-node ${sub.status.toLowerCase().replace(' ', '')}`}>
                                      <div className="tree-node-title">{sub.name}</div>
                                      <div className="tree-node-vuln">{sub.vulnerability}</div>
                                      <span className={`badge ${sub.status === 'Mitigated' ? 'low' : 'medium'}`} style={{ fontSize: '0.6rem', marginTop: '6px' }}>
                                        {sub.status}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              </>
                            )}
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </div>

                <div style={{ background: 'rgba(0,0,0,0.2)', padding: '14px', borderRadius: '6px', border: '1px solid var(--border-color)', fontSize: '0.85rem' }}>
                  <strong>Risk Remediation Strategy:</strong>
                  <p style={{ marginTop: '4px', color: 'var(--text-secondary)' }}>
                    Patching CVE gaps directly mitigates pathways in the attack tree, halting theoretical lateral steps. For example, patching <strong>CVE-2024-3400</strong> instantly disconnects the edge server compromises from reaching database backends.
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Tab 5: INFRASTRUCTURE INTEGRATIONS */}
        {activeTab === 'integration' && (
          <div className="dashboard-grid-2">
            {/* SIEM and Endpoint controllers */}
            <div className="cyber-card">
              <div className="cyber-card-title">
                <Link size={18} /> Endpoint Protection Console (EDR)
              </div>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                Active domain endpoints running the Aegis agent. If malware or ransomware activity is confirmed, isolate the machine to cut lateral network interface.
              </p>

              <div className="cyber-table-container">
                <table className="cyber-table">
                  <thead>
                    <tr>
                      <th>Host Name</th>
                      <th>IP Address</th>
                      <th>Operational OS</th>
                      <th>Agent Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpoints.map(e => (
                      <tr key={e.id}>
                        <td>
                          <div style={{ fontWeight: '600', color: '#fff' }}>{e.name}</div>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Logged User: {e.user}</div>
                        </td>
                        <td>{e.ip}</td>
                        <td style={{ fontSize: '0.8rem' }}>{e.os}</td>
                        <td>
                          <span className={`badge ${
                            e.status === 'Isolated' ? 'medium' : (e.status === 'Compromised' ? 'critical' : 'low')
                          }`}>
                            {e.status}
                          </span>
                        </td>
                        <td>
                          <button
                            className={`cyber-button ${e.status === 'Isolated' ? '' : 'danger'}`}
                            style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                            onClick={() => handleToggleIsolation(e.id)}
                          >
                            {e.status === 'Isolated' ? (
                              <>
                                <Wifi size={12} /> Reconnect
                              </>
                            ) : (
                              <>
                                <WifiOff size={12} /> Isolate
                              </>
                            )}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Firewall configuration command generator & SIEM outputs */}
            <div className="cyber-card">
              <div className="cyber-card-title">
                <Sliders size={18} /> Firewall Blocking Generator
              </div>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                Generates security filtering commands for perimeter hardware blocking malicious outbound connections.
              </p>

              <div style={{ marginBottom: '14px' }}>
                <span className="result-label">Active Targeting Threat</span>
                <h4 style={{ color: '#fff', fontSize: '1rem', marginTop: '4px' }}>
                  {selectedAlert ? `${selectedAlert.id} - ${selectedAlert.category}` : 'No alert chosen'}
                </h4>
              </div>

              {selectedAlert ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                  <div>
                    <span className="result-label">Palo Alto Network CLI Configuration</span>
                    <pre className="details-block" style={{ fontSize: '0.75rem', overflowX: 'auto', background: '#000', color: 'var(--accent-blue)', marginTop: '4px' }}>
                      {firewallCommands.paloalto}
                    </pre>
                  </div>

                  <div>
                    <span className="result-label">Cisco ASA Command Access-List</span>
                    <pre className="details-block" style={{ fontSize: '0.75rem', overflowX: 'auto', background: '#000', color: 'var(--accent-blue)', marginTop: '4px' }}>
                      {firewallCommands.cisco}
                    </pre>
                  </div>

                  <div>
                    <span className="result-label">Linux Host iptables Filter Rule</span>
                    <pre className="details-block" style={{ fontSize: '0.75rem', overflowX: 'auto', background: '#000', color: 'var(--accent-blue)', marginTop: '4px' }}>
                      {firewallCommands.iptables}
                    </pre>
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '16px' }}>
                    <span className="result-label">SIEM JSON Telemetry Payload</span>
                    <pre className="details-block" style={{ fontSize: '0.7rem', overflow: 'auto', maxHeight: '120px', background: '#03050a', color: 'var(--text-secondary)', marginTop: '4px' }}>
                      {JSON.stringify(selectedAlert, null, 2)}
                    </pre>
                  </div>
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: '60px 20px', color: 'var(--text-muted)' }}>
                  Highlight a live incident feed log to generate perimeter block rules.
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab 6: COLLABORATION WORKSPACE & REPORTS */}
        {activeTab === 'collaboration' && (
          <div>
            {!reportPreview ? (
              <div className="dashboard-grid-2">
                {/* Incident selection & Comment tracking */}
                <div className="cyber-card">
                  <div className="cyber-card-title">
                    <Users size={18} /> Threat Incident Workspace
                  </div>
                  <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                    Security analysts collaborate in real-time. Pick an open ticket identifier to post diagnostic comments, log threat verification, or trigger remediation details.
                  </p>

                  <div className="form-group">
                    <label>Select active threat ticket</label>
                    <select
                      className="form-input"
                      value={collabAlertId}
                      onChange={(e) => setCollabAlertId(e.target.value)}
                      style={{ background: '#03050a', border: '1px solid var(--border-color)' }}
                    >
                      {alerts.map(a => (
                        <option key={a.id} value={a.id}>{a.id} - [{a.category}] {a.description.substring(0, 45)}...</option>
                      ))}
                    </select>
                  </div>

                  <div style={{ marginTop: '20px' }}>
                    <span className="result-label" style={{ marginBottom: '10px', display: 'block' }}>Ticket Discussion Feed</span>
                    <div className="comments-list">
                      {(ticketComments[collabAlertId] || []).map((c, idx) => (
                        <div key={idx} className="comment-item">
                          <div className="comment-meta">
                            <span className="comment-author">{c.author}</span>
                            <span>{c.timestamp}</span>
                          </div>
                          <p className="comment-text">{c.text}</p>
                        </div>
                      ))}
                      {(!ticketComments[collabAlertId] || ticketComments[collabAlertId].length === 0) && (
                        <div style={{ textAlign: 'center', padding: '20px', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                          No comments posted yet. Add a detail below to document incident diagnostics.
                        </div>
                      )}
                    </div>

                    <form onSubmit={handleAddComment} className="comment-form">
                      <input
                        type="text"
                        className="comment-input"
                        placeholder="Add diagnostic comments or analyst notes..."
                        value={newComment}
                        onChange={(e) => setNewComment(e.target.value)}
                        required
                      />
                      <button type="submit" className="cyber-button" style={{ padding: '10px' }}>
                        <Send size={16} />
                      </button>
                    </form>
                  </div>
                </div>

                {/* Threat report generator */}
                <div className="cyber-card">
                  <div className="cyber-card-title">
                    <FileText size={18} /> Threat Intelligence Report Creator
                  </div>
                  <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
                    Generate comprehensive threat intelligence reports containing detailed analysis of attack vectors, TTPs (Tactics, Techniques, and Procedures), and recommended mitigation strategies.
                  </p>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '14px', background: 'rgba(0,0,0,0.15)', padding: '16px', borderRadius: '8px', border: '1px solid var(--border-color)' }}>
                    <div>
                      <strong style={{ color: '#fff', fontSize: '0.95rem' }}>Report Scope:</strong> {activeCollabAlert.id}
                    </div>
                    <div>
                      <strong>Category:</strong> {activeCollabAlert.category}
                    </div>
                    <div>
                      <strong>Summary:</strong> {activeCollabAlert.description}
                    </div>
                    <div>
                      <strong>Assigned:</strong> {activeCollabAlert.assignedTo}
                    </div>

                    <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '10px' }}>
                      <span className="result-label">Report Sections Included</span>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginTop: '6px' }}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.85rem', color: '#fff' }}>
                          <input type="checkbox" defaultChecked disabled /> Executive Summary
                        </label>
                        <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.85rem', color: '#fff' }}>
                          <input type="checkbox" defaultChecked disabled /> Tactical Indicators (IOCs)
                        </label>
                        <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.85rem', color: '#fff' }}>
                          <input type="checkbox" defaultChecked disabled /> Recommended Mitigation Steps
                        </label>
                      </div>
                    </div>

                    <button
                      className="cyber-button"
                      style={{ marginTop: '10px' }}
                      onClick={() => setReportPreview(true)}
                    >
                      <FileText size={16} /> Generate & Preview PDF Report
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              /* PDF Report simulation */
              <div className="cyber-card app-fade-in" style={{ background: '#fff', color: '#000', padding: '40px', maxWidth: '800px', margin: '0 auto', border: '1px solid #ddd' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '2px solid #000', paddingBottom: '20px', marginBottom: '20px' }}>
                  <div>
                    <h2 style={{ color: '#000', fontSize: '1.75rem', fontWeight: '800' }}>THREAT INTELLIGENCE REPORT</h2>
                    <span style={{ fontSize: '0.85rem', color: '#666', fontFamily: 'var(--font-mono)' }}>CONFIDENTIAL // INTERNAL SOC ONLY</span>
                  </div>
                  <div style={{ textAlign: 'right' }}>
                    <div style={{ fontWeight: '600' }}>ABC CORPORATION</div>
                    <div style={{ fontSize: '0.8rem', color: '#666' }}>{new Date().toLocaleDateString()}</div>
                    <div style={{ fontSize: '0.8rem', color: '#666' }}>Ticket Reference: {activeCollabAlert.id}</div>
                  </div>
                </div>

                <div style={{ marginBottom: '24px' }}>
                  <h3 style={{ color: '#000', borderBottom: '1px solid #ccc', paddingBottom: '4px', fontSize: '1.1rem', textTransform: 'uppercase', marginBottom: '8px' }}>
                    1. Executive Incident Summary
                  </h3>
                  <p style={{ fontSize: '0.9rem', lineHeight: '1.5', color: '#333' }}>
                    On {activeCollabAlert.timestamp.includes('T') ? new Date(activeCollabAlert.timestamp).toLocaleString() : activeCollabAlert.timestamp}, Aegis ThreatIntel detected a high-priority <strong>{activeCollabAlert.category}</strong> incident. 
                    The event description reports: <em>"{activeCollabAlert.description}"</em>. The intrusion vectors targeted asset <strong>{activeCollabAlert.target}</strong> coming from node IP <strong>{activeCollabAlert.source}</strong>.
                  </p>
                </div>

                <div style={{ marginBottom: '24px' }}>
                  <h3 style={{ color: '#000', borderBottom: '1px solid #ccc', paddingBottom: '4px', fontSize: '1.1rem', textTransform: 'uppercase', marginBottom: '8px' }}>
                    2. Tactical Indicators of Compromise (IOCs)
                  </h3>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem', textAlign: 'left', marginBottom: '10px' }}>
                    <thead>
                      <tr style={{ background: '#eee' }}>
                        <th style={{ padding: '8px', border: '1px solid #ddd' }}>Indicator Type</th>
                        <th style={{ padding: '8px', border: '1px solid #ddd' }}>Command Line Block Targets</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeCollabAlert.iocs.ips.map((ip, i) => (
                        <tr key={`ip-${i}`}>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontWeight: '600' }}>IP Address</td>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontFamily: 'var(--font-mono)' }}>{ip}</td>
                        </tr>
                      ))}
                      {activeCollabAlert.iocs.domains.map((dom, i) => (
                        <tr key={`dom-${i}`}>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontWeight: '600' }}>Malicious Domain</td>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontFamily: 'var(--font-mono)' }}>{dom}</td>
                        </tr>
                      ))}
                      {activeCollabAlert.iocs.hashes.map((hash, i) => (
                        <tr key={`hash-${i}`}>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontWeight: '600' }}>SHA256 File Hash</td>
                          <td style={{ padding: '8px', border: '1px solid #ddd', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>{hash}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div style={{ marginBottom: '24px' }}>
                  <h3 style={{ color: '#000', borderBottom: '1px solid #ccc', paddingBottom: '4px', fontSize: '1.1rem', textTransform: 'uppercase', marginBottom: '8px' }}>
                    3. Chronological Technical logs & Analyst Comments
                  </h3>
                  <div style={{ fontSize: '0.85rem', background: '#f9f9f9', padding: '12px', borderLeft: '3px solid #666', marginBottom: '10px', fontStyle: 'italic', whiteSpace: 'pre-line' }}>
                    {activeCollabAlert.details}
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {(ticketComments[activeCollabAlert.id] || []).map((c, idx) => (
                      <div key={idx} style={{ fontSize: '0.8rem', borderBottom: '1px dashed #eee', paddingBottom: '4px' }}>
                        <strong>[{c.timestamp}] {c.author}:</strong> {c.text}
                      </div>
                    ))}
                  </div>
                </div>

                <div style={{ marginBottom: '24px' }}>
                  <h3 style={{ color: '#000', borderBottom: '1px solid #ccc', paddingBottom: '4px', fontSize: '1.1rem', textTransform: 'uppercase', marginBottom: '8px' }}>
                    4. Tactical Mitigations & Strategic Action Plan
                  </h3>
                  <ul style={{ fontSize: '0.85rem', paddingLeft: '20px', lineHeight: '1.6', color: '#333' }}>
                    <li>Deploy perimeter access rules on external routers to drop all network packages targeting/coming from: <code>{activeCollabAlert.source}</code>.</li>
                    {activeCollabAlert.category === 'Ransomware' && (
                      <li>Initiate immediate logical network host isolation of <code>{activeCollabAlert.target}</code> using the EDR Agent controller.</li>
                    )}
                    {activeCollabAlert.category === 'Insider Threat' && (
                      <li>Temporarily freeze the user credentials of the associated account in Active Directory to prevent database pool abuse.</li>
                    )}
                    <li>Distribute file hash signatures <code>{activeCollabAlert.iocs.hashes.join(', ') || 'N/A'}</code> to host EDR definitions.</li>
                  </ul>
                </div>

                <div style={{ borderTop: '1px solid #ccc', paddingTop: '20px', display: 'flex', gap: '10px', justifyContent: 'flex-end' }}>
                  <button
                    className="cyber-button"
                    style={{ background: '#000', color: '#fff', borderColor: '#000' }}
                    onClick={() => window.print()}
                  >
                    <FileDown size={16} /> Print Report
                  </button>
                  <button
                    className="preset-pill"
                    style={{ border: '1px solid #666', color: '#666' }}
                    onClick={() => setReportPreview(false)}
                  >
                    Return to Hub
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
