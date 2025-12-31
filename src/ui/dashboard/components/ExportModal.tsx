import React from 'react';
import { ITokenData } from '../../../shared/types';
import { downloadFile, formatJSON } from '../../../shared/utils';

interface Props {
  tokens: ITokenData[];
  onClose: () => void;
}

export const ExportModal: React.FC<Props> = ({ tokens, onClose }) => {
  const handleDownload = (format: 'json' | 'csv') => {
    const filename = `jwt-sentinel-export-${new Date().toISOString().slice(0,10)}`;
    
    if (format === 'json') {
      const data = {
        exportedAt: new Date().toISOString(),
        count: tokens.length,
        tokens: tokens
      };
      downloadFile(formatJSON(data), `${filename}.json`, 'application/json');
    } else {
      // Simple CSV Logic
      const headers = ['id', 'domain', 'source', 'grade', 'risk_score', 'timestamp'];
      const rows = tokens.map(t => [
        t.id, t.domain, t.source, t.riskScore.grade, t.riskScore.total, new Date(t.timestamp).toISOString()
      ].join(','));
      const csv = [headers.join(','), ...rows].join('\n');
      downloadFile(csv, `${filename}.csv`, 'text/csv');
    }
  };

  return (
    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50">
      <div className="bg-gray-800 rounded-lg p-6 w-96 border border-gray-700 shadow-xl">
        <h3 className="text-xl font-bold text-white mb-4">Export Data</h3>
        <p className="text-gray-400 text-sm mb-6">
          Exporting {tokens.length} tokens. Choose format:
        </p>
        
        <div className="grid grid-cols-2 gap-4">
          <button 
            onClick={() => handleDownload('json')}
            className="flex flex-col items-center justify-center p-4 bg-gray-700 hover:bg-gray-600 rounded border border-gray-600 transition-colors"
          >
            <span className="text-2xl mb-2">📋</span>
            <span className="text-white font-bold">JSON</span>
            <span className="text-xs text-gray-400">Full Details</span>
          </button>

          <button 
             onClick={() => handleDownload('csv')}
             className="flex flex-col items-center justify-center p-4 bg-gray-700 hover:bg-gray-600 rounded border border-gray-600 transition-colors"
          >
            <span className="text-2xl mb-2">📊</span>
            <span className="text-white font-bold">CSV</span>
            <span className="text-xs text-gray-400">Summary Only</span>
          </button>
        </div>

        <button 
          onClick={onClose}
          className="w-full mt-6 py-2 text-gray-400 hover:text-white"
        >
          Cancel
        </button>
      </div>
    </div>
  );
};