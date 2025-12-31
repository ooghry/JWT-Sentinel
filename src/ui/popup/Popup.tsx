import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ITokenData } from '../../shared/types';
import '../../index.css';

const Popup = () => {
  const [tokens, setTokens] = useState<ITokenData[]>([]);
  const [currentDomain, setCurrentDomain] = useState('');

  useEffect(() => {
    // 1. Get current tab domain
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]?.url) {
        try {
          const domain = new URL(tabs[0].url).hostname;
          setCurrentDomain(domain);
        } catch {}
      }
    });

    // 2. Get data
    chrome.runtime.sendMessage({ action: 'GET_DATA' }, (response) => {
      if (response && response.tokens) {
        setTokens(response.tokens);
      }
    });
  }, []);

  // Filter tokens for current domain (loose match)
  const currentTokens = tokens.filter(t => currentDomain && t.domain.includes(currentDomain));
  const otherTokensCount = tokens.length - currentTokens.length;

  const openDashboard = () => {
    chrome.tabs.create({ url: 'src/ui/dashboard/index.html' });
  };

  const clearAll = () => {
    chrome.runtime.sendMessage({ action: 'CLEAR_ALL' }, () => {
        setTokens([]);
    });
  };

  return (
    <div className="bg-gray-900 text-white h-full flex flex-col font-sans">
      {/* Header */}
      <div className="p-4 bg-gray-800 border-b border-gray-700 flex justify-between items-center">
        <h1 className="font-bold text-red-500 flex items-center gap-2">
          <span>🛡️</span> JWT Sentinel
        </h1>
        <button onClick={openDashboard} className="text-xs bg-blue-600 px-2 py-1 rounded hover:bg-blue-500">
          Dashboard ↗
        </button>
      </div>

      {/* Stats */}
      <div className="p-4 flex-1 overflow-auto">
        {currentTokens.length > 0 ? (
          <>
            <div className="text-xs text-gray-500 uppercase mb-2">Detected on this page</div>
            <div className="space-y-2">
              {currentTokens.map(token => (
                <div key={token.id} className="bg-gray-800 p-2 rounded border border-gray-700 flex justify-between items-center">
                  <div className="flex flex-col overflow-hidden">
                    <span className="text-xs font-mono truncate w-40 text-gray-300">{token.source}</span>
                    <span className="text-[10px] text-gray-500 truncate w-40">{token.fingerprint}</span>
                  </div>
                  <div className={`px-2 py-1 rounded text-xs font-bold ${
                    token.riskScore.grade === 'F' || token.riskScore.grade === 'D' ? 'bg-red-900 text-red-300' : 'bg-green-900 text-green-300'
                  }`}>
                    {token.riskScore.grade}
                  </div>
                </div>
              ))}
            </div>
          </>
        ) : (
          <div className="text-center py-8 opacity-50">
            <div className="text-4xl mb-2">😴</div>
            <div className="text-sm">No tokens detected here.</div>
          </div>
        )}

        {otherTokensCount > 0 && (
           <div className="mt-4 p-2 bg-gray-800/50 rounded text-center text-xs text-gray-400">
             + {otherTokensCount} tokens from other domains
           </div>
        )}
      </div>

      {/* Footer */}
      <div className="p-3 bg-gray-800 border-t border-gray-700 flex justify-between">
        <button onClick={clearAll} className="text-xs text-gray-500 hover:text-white">Clear All</button>
        <div className="text-xs text-gray-600">v3.0.0</div>
      </div>
    </div>
  );
};

const root = createRoot(document.getElementById('root')!);
root.render(<Popup />);