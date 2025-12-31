import React from 'react';
import { IFilterOptions } from '../../../shared/types';

interface Props {
  filters: IFilterOptions;
  onChange: (filters: IFilterOptions) => void;
  onReset: () => void;
  totalCount: number;
  filteredCount: number;
}

export const Filters: React.FC<Props> = ({ filters, onChange, onReset, totalCount, filteredCount }) => {
  const handleChange = (key: keyof IFilterOptions, value: any) => {
    onChange({ ...filters, [key]: value });
  };

  return (
    <div className="bg-gray-800 p-4 border-b border-gray-700 space-y-4">
      <div className="flex gap-4">
        {/* Search */}
        <div className="flex-1">
          <input
            type="text"
            placeholder="Search domain, payload, or hash..."
            className="w-full bg-gray-900 border border-gray-700 rounded px-3 py-2 text-sm text-white focus:border-blue-500 outline-none"
            value={filters.searchTerm}
            onChange={(e) => handleChange('searchTerm', e.target.value)}
          />
        </div>

        {/* Counts */}
        <div className="flex items-center gap-2 text-sm text-gray-400">
          <span className="text-white font-bold">{filteredCount}</span>
          <span>/</span>
          <span>{totalCount} tokens</span>
        </div>
      </div>

      <div className="flex flex-wrap gap-4 text-sm">
        {/* Severity */}
        <select 
          className="bg-gray-900 border border-gray-700 rounded px-2 py-1 text-gray-300"
          value={filters.hasIssues}
          onChange={(e) => handleChange('hasIssues', e.target.value)}
        >
          <option value="all">All Status</option>
          <option value="yes">Has Issues</option>
          <option value="no">Safe Only</option>
        </select>

        {/* Time Range */}
        <select 
          className="bg-gray-900 border border-gray-700 rounded px-2 py-1 text-gray-300"
          value={filters.timeRange}
          onChange={(e) => handleChange('timeRange', e.target.value)}
        >
          <option value="all">All Time</option>
          <option value="1h">Last Hour</option>
          <option value="24h">Last 24 Hours</option>
        </select>

        {/* Risk Score Range */}
        <div className="flex items-center gap-2 bg-gray-900 border border-gray-700 rounded px-2 py-1">
          <span className="text-gray-500 text-xs">Min Risk:</span>
          <input 
            type="number" 
            min="0" max="100"
            className="w-12 bg-transparent text-white outline-none"
            value={filters.minRiskScore}
            onChange={(e) => handleChange('minRiskScore', parseInt(e.target.value))}
          />
        </div>

        {/* Toggles */}
        <label className="flex items-center gap-2 cursor-pointer select-none">
          <input 
            type="checkbox" 
            checked={filters.expiredOnly}
            onChange={(e) => handleChange('expiredOnly', e.target.checked)}
            className="rounded bg-gray-700 border-gray-600"
          />
          <span className="text-gray-300">Expired Only</span>
        </label>

        <label className="flex items-center gap-2 cursor-pointer select-none">
          <input 
            type="checkbox" 
            checked={filters.correlatedOnly}
            onChange={(e) => handleChange('correlatedOnly', e.target.checked)}
            className="rounded bg-gray-700 border-gray-600"
          />
          <span className="text-gray-300">Correlated Only</span>
        </label>

        <button 
          onClick={onReset}
          className="ml-auto text-xs text-red-400 hover:text-red-300 underline"
        >
          Reset Filters
        </button>
      </div>
    </div>
  );
};