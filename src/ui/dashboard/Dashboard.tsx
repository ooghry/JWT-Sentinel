import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { TokenList } from './components/TokenList';
import { TokenDetails } from './components/TokenDetails'; // New
import { Repeater } from './components/Repeater';
import { CorrelationView } from './components/CorrelationView'; // New
import { Filters } from './components/Filters';
import { ExportModal } from './components/ExportModal';
import { ITokenData, ITokenGroup, IFilterOptions } from '../../shared/types';
import '../../index.css';

const defaultFilters: IFilterOptions = {
  searchTerm: '',
  domain: '',
  source: '',
  severity: '',
  hasIssues: 'all',
  expiredOnly: false,
  minRiskScore: 0,
  maxRiskScore: 100,
  correlatedOnly: false,
  timeRange: 'all'
};

const Dashboard = () => {
  const [tokens, setTokens] = useState<ITokenData[]>([]);
  const [groups, setGroups] = useState<ITokenGroup[]>([]);
  const [filteredTokens, setFilteredTokens] = useState<ITokenData[]>([]);
  
  // Views: Monitor, Correlation, Repeater, Details
  const [activeView, setActiveView] = useState<'monitor' | 'correlation' | 'repeater'>('monitor');
  const [selectedTokenId, setSelectedTokenId] = useState<string | null>(null);
  const [repeaterToken, setRepeaterToken] = useState<ITokenData | null>(null);
  
  const [filters, setFilters] = useState<IFilterOptions>(defaultFilters);
  const [showExportModal, setShowExportModal] = useState(false);

  // Load Initial Data
  useEffect(() => {
    const loadData = () => {
      chrome.runtime.sendMessage({ action: 'GET_DATA' }, (response) => {
        if (response) {
          setTokens(response.tokens || []);
          setGroups(response.groups || []);
        }
      });
    };

    loadData();
    const interval = setInterval(loadData, 2000); // Polling for updates
    return () => clearInterval(interval);
  }, []);

  // Filter Logic
  useEffect(() => {
    let result = [...tokens];
    
    // ... (Filter logic simplified for brevity - same as v2 but with new fields)
    if (filters.searchTerm) {
        const term = filters.searchTerm.toLowerCase();
        result = result.filter(t => t.domain.includes(term) || JSON.stringify(t.payload).includes(term));
    }
    
    // Risk Score Filter
    result = result.filter(t => t.riskScore.total >= filters.minRiskScore && t.riskScore.total <= filters.maxRiskScore);

    setFilteredTokens(result);
  }, [tokens, filters]);

  const handleSelectToken = (id: string) => {
    setSelectedTokenId(id);
  };

  const handleSendToRepeater = (token: ITokenData) => {
    setRepeaterToken(token);
    setActiveView('repeater');
    setSelectedTokenId(null);
  };

  const handleDeleteToken = (_id: string) => {
    // Logic to delete token via message
  };

  // Render Logic
  const renderContent = () => {
    if (selectedTokenId) {
      const token = tokens.find(t => t.id === selectedTokenId);
      if (token) {
        return (
          <TokenDetails 
            token={token} 
            onClose={() => setSelectedTokenId(null)}
            onSendToRepeater={handleSendToRepeater}
          />
        );
      }
    }

    switch (activeView) {
      case 'monitor':
        return (
          <>
            <Filters filters={filters} onChange={setFilters} onReset={() => setFilters(defaultFilters)} totalCount={tokens.length} filteredCount={filteredTokens.length} />
            <TokenList tokens={filteredTokens} onSelect={handleSelectToken} onDelete={handleDeleteToken} />
          </>
        );
      case 'correlation':
        return <CorrelationView groups={groups} onSelectToken={(id) => { setActiveView('monitor'); setSelectedTokenId(id); }} />;
      case 'repeater':
        return <Repeater initialToken={repeaterToken} />;
      default:
        return <div>Unknown View</div>;
    }
  };

  return (
    <div className="flex h-screen bg-gray-900 text-white font-sans overflow-hidden">
      {/* Sidebar */}
      <aside className="w-64 bg-gray-800 border-r border-gray-700 flex flex-col shrink-0">
        <div className="p-4 border-b border-gray-700">
           <h1 className="text-xl font-bold text-red-500">JWT Sentinel v3</h1>
        </div>
        
        <nav className="p-2 space-y-1">
          <button onClick={() => { setActiveView('monitor'); setSelectedTokenId(null); }} className={`w-full p-3 rounded text-left flex gap-3 ${activeView === 'monitor' ? 'bg-gray-700 text-white' : 'text-gray-400 hover:bg-gray-700/50'}`}>
            <span>🛡️</span> Monitor
          </button>
          <button onClick={() => { setActiveView('correlation'); setSelectedTokenId(null); }} className={`w-full p-3 rounded text-left flex gap-3 ${activeView === 'correlation' ? 'bg-gray-700 text-white' : 'text-gray-400 hover:bg-gray-700/50'}`}>
            <span>🔗</span> Correlations <span className="bg-blue-900 text-xs px-2 rounded-full ml-auto">{groups.length}</span>
          </button>
          <button onClick={() => { setActiveView('repeater'); setSelectedTokenId(null); }} className={`w-full p-3 rounded text-left flex gap-3 ${activeView === 'repeater' ? 'bg-gray-700 text-white' : 'text-gray-400 hover:bg-gray-700/50'}`}>
            <span>⚔️</span> Repeater
          </button>
        </nav>

        <div className="mt-auto p-4 border-t border-gray-700">
           <button onClick={() => setShowExportModal(true)} className="w-full py-2 bg-gray-700 rounded text-sm">Export Data</button>
        </div>
      </aside>

      {/* Main */}
      <main className="flex-1 flex flex-col h-full overflow-hidden">
        {renderContent()}
      </main>

      {showExportModal && <ExportModal tokens={tokens} onClose={() => setShowExportModal(false)} />}
    </div>
  );
};

const root = createRoot(document.getElementById('root')!);
root.render(<Dashboard />);