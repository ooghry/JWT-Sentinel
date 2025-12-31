import React, { useMemo } from 'react';
import { ITokenData } from '../../../shared/types';
import { diffPayloads } from '../../../shared/analysis';

interface Props {
  tokenA: ITokenData;
  tokenB: ITokenData;
}

export const PayloadDiff: React.FC<Props> = ({ tokenA, tokenB }) => {
  const diff = useMemo(() => diffPayloads(tokenA, tokenB), [tokenA, tokenB]);

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between bg-gray-800 p-3 border-b border-gray-700">
        <div className="text-sm font-bold text-gray-300">Diff Analysis</div>
        <div className="text-xs bg-gray-700 px-2 py-1 rounded text-white">
          Score: {diff.diffScore}% Difference
        </div>
      </div>

      <div className="flex-1 grid grid-cols-2 divide-x divide-gray-700 overflow-hidden">
        {/* Token A */}
        <div className="overflow-auto p-4 bg-gray-900">
          <div className="text-xs text-gray-500 mb-2 uppercase">Original ({tokenA.source})</div>
          <pre className="text-xs font-mono">
            {JSON.stringify(tokenA.payload, null, 2).split('\n').map((line, i) => {
              // Simple highlighting logic
              const key = line.split('"')[1];
              const isRemoved = diff.removedClaims.includes(key);
              const isChanged = diff.changedClaims.some(c => c.claim === key);
              
              return (
                <div key={i} className={`${
                  isRemoved ? 'bg-red-900/30 text-red-300' : 
                  isChanged ? 'bg-yellow-900/30 text-yellow-300' : 'text-gray-400'
                }`}>
                  {line}
                </div>
              );
            })}
          </pre>
        </div>

        {/* Token B */}
        <div className="overflow-auto p-4 bg-gray-900">
          <div className="text-xs text-gray-500 mb-2 uppercase">Comparison ({tokenB.source})</div>
          <pre className="text-xs font-mono">
             {JSON.stringify(tokenB.payload, null, 2).split('\n').map((line, i) => {
              const key = line.split('"')[1];
              const isAdded = diff.addedClaims.includes(key);
              const isChanged = diff.changedClaims.some(c => c.claim === key);
              
              return (
                <div key={i} className={`${
                  isAdded ? 'bg-green-900/30 text-green-300' : 
                  isChanged ? 'bg-yellow-900/30 text-yellow-300' : 'text-gray-400'
                }`}>
                  {line}
                </div>
              );
            })}
          </pre>
        </div>
      </div>
      
      {/* Legend */}
      <div className="bg-gray-800 p-2 text-xs flex gap-4 border-t border-gray-700">
        <span className="flex items-center gap-1"><span className="w-3 h-3 bg-red-900/50 border border-red-500"></span> Removed</span>
        <span className="flex items-center gap-1"><span className="w-3 h-3 bg-green-900/50 border border-green-500"></span> Added</span>
        <span className="flex items-center gap-1"><span className="w-3 h-3 bg-yellow-900/50 border border-yellow-500"></span> Changed</span>
      </div>
    </div>
  );
};