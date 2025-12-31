import React, { useState } from 'react';
import { ITokenGroup } from '../../../shared/types';

interface Props {
  groups: ITokenGroup[];
  onSelectToken: (tokenId: string) => void;
}

export const CorrelationView: React.FC<Props> = ({ groups, onSelectToken }) => {
  const [expandedGroup, setExpandedGroup] = useState<string | null>(null);

  if (groups.length === 0) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center text-gray-500">
        <span className="text-6xl mb-4 opacity-30">🔗</span>
        <p>No correlations detected yet.</p>
      </div>
    );
  }

  return (
    <div className="flex-1 overflow-auto p-4 space-y-4">
      {groups.map(group => (
        <div key={group.groupId} className="bg-gray-800 rounded-lg border border-gray-700 overflow-hidden">
          {/* Group Header */}
          <div 
            className="p-4 flex items-center justify-between cursor-pointer bg-gray-800 hover:bg-gray-750"
            onClick={() => setExpandedGroup(expandedGroup === group.groupId ? null : group.groupId)}
          >
            <div className="flex items-center gap-4">
              <span className="text-2xl opacity-50">
                {group.correlations[0]?.correlationType === 'jti_reuse' ? '🔄' : 
                 group.correlations[0]?.correlationType === 'token_rotation' ? '⏳' : '🔗'}
              </span>
              <div>
                <div className="font-bold text-white flex items-center gap-2">
                  Group: {group.groupId.substring(0, 12)}...
                  <span className="px-2 py-0.5 bg-blue-900/50 text-blue-300 text-xs rounded border border-blue-800">
                    {group.tokens.length} Tokens
                  </span>
                </div>
                <div className="text-xs text-gray-500 mt-1">
                  {group.statistics.uniqueEndpoints} Endpoints • {group.statistics.uniqueDomains} Domains
                </div>
              </div>
            </div>
            <div className="text-gray-400 transform transition-transform duration-200">
               {expandedGroup === group.groupId ? '▼' : '▶'}
            </div>
          </div>

          {/* Expanded Content */}
          {expandedGroup === group.groupId && (
            <div className="border-t border-gray-700 bg-gray-900/50 p-4">
              {/* Correlations List */}
              <div className="mb-4 space-y-2">
                {group.correlations.map((corr, idx) => (
                  <div key={idx} className="bg-red-900/20 border border-red-900/30 p-3 rounded text-sm">
                    <div className="font-bold text-red-300 mb-1">{corr.description}</div>
                    <ul className="list-disc list-inside text-xs text-gray-400">
                      {corr.implications.map((imp, i) => <li key={i}>{imp}</li>)}
                    </ul>
                  </div>
                ))}
              </div>

              {/* Tokens in Group */}
              <div className="grid grid-cols-1 gap-2">
                {group.tokens.map(token => (
                  <div 
                    key={token.id}
                    onClick={() => onSelectToken(token.id)}
                    className="flex items-center gap-3 p-2 bg-gray-800 rounded border border-gray-700 hover:border-blue-500 cursor-pointer transition-colors"
                  >
                    <span className={`w-2 h-2 rounded-full ${token.riskScore.grade === 'A' ? 'bg-green-500' : 'bg-red-500'}`}></span>
                    <span className="font-mono text-xs text-gray-300">{token.source}</span>
                    <span className="text-xs text-gray-500 truncate flex-1">{token.url}</span>
                    <span className="text-xs font-mono text-blue-300">{token.header.alg}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
};