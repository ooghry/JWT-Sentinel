import React, { useState, useEffect } from 'react';
import { ITokenData, IRepeaterRequest, IRepeaterResponse } from '../../../shared/types';
import { executeRequest, generateDefaultHeaders } from '../../../shared/attack';
import { formatJSON } from '../../../shared/utils';

interface Props {
  initialToken: ITokenData | null;
}

export const Repeater: React.FC<Props> = ({ initialToken }) => {
  const [request, setRequest] = useState<IRepeaterRequest>({
    url: '',
    method: 'GET',
    headers: {},
    body: '',
    token: ''
  });
  const [headersText, setHeadersText] = useState('');
  const [response, setResponse] = useState<IRepeaterResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (initialToken) {
      const headers = generateDefaultHeaders(initialToken.raw);
      setRequest({
        url: initialToken.url || 'https://api.example.com/protected',
        method: initialToken.method || 'GET',
        headers: JSON.parse(headers),
        token: initialToken.raw,
        body: ''
      });
      setHeadersText(headers);
    }
  }, [initialToken]);

  const handleSend = async () => {
    setLoading(true);
    try {
      // Parse headers from text
      let parsedHeaders = {};
      try {
        parsedHeaders = JSON.parse(headersText);
      } catch {
        alert('Invalid JSON in headers');
        setLoading(false);
        return;
      }

      const reqToSend = { ...request, headers: parsedHeaders };
      const res = await executeRequest(reqToSend);
      setResponse(res);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex h-full flex-col md:flex-row divide-y md:divide-y-0 md:divide-x divide-gray-700">
      {/* Request Pane */}
      <div className="flex-1 flex flex-col p-4 bg-gray-900 space-y-4 overflow-auto">
        <h3 className="font-bold text-gray-400 uppercase text-sm">Request</h3>
        
        <div className="flex gap-2">
          <select 
            className="bg-gray-800 border border-gray-700 rounded px-3 py-2 text-white"
            value={request.method}
            onChange={(e) => setRequest({...request, method: e.target.value})}
          >
            <option>GET</option>
            <option>POST</option>
            <option>PUT</option>
            <option>DELETE</option>
            <option>PATCH</option>
          </select>
          <input 
            className="flex-1 bg-gray-800 border border-gray-700 rounded px-3 py-2 text-white font-mono text-sm"
            placeholder="https://api.example.com/resource"
            value={request.url}
            onChange={(e) => setRequest({...request, url: e.target.value})}
          />
          <button 
            onClick={handleSend}
            disabled={loading}
            className="bg-red-600 hover:bg-red-700 text-white px-6 rounded font-bold disabled:opacity-50"
          >
            {loading ? '...' : 'Send'}
          </button>
        </div>

        <div className="flex-1 flex flex-col gap-2">
          <label className="text-xs text-gray-500">Headers (JSON)</label>
          <textarea 
            className="flex-1 bg-gray-800 border border-gray-700 rounded p-3 font-mono text-xs text-green-300 resize-none focus:border-blue-500 outline-none"
            value={headersText}
            onChange={(e) => setHeadersText(e.target.value)}
          />
        </div>

        <div className="flex-1 flex flex-col gap-2">
          <label className="text-xs text-gray-500">Body</label>
          <textarea 
            className="flex-1 bg-gray-800 border border-gray-700 rounded p-3 font-mono text-xs text-gray-300 resize-none focus:border-blue-500 outline-none"
            value={request.body}
            onChange={(e) => setRequest({...request, body: e.target.value})}
            placeholder="{}"
          />
        </div>
      </div>

      {/* Response Pane */}
      <div className="flex-1 flex flex-col p-4 bg-gray-850 space-y-4 overflow-auto">
        <h3 className="font-bold text-gray-400 uppercase text-sm">Response</h3>
        
        {response ? (
          <>
            <div className="flex items-center gap-4 text-sm bg-gray-800 p-2 rounded border border-gray-700">
              <span className={`font-bold ${response.status >= 200 && response.status < 300 ? 'text-green-400' : 'text-red-400'}`}>
                {response.status} {response.statusText}
              </span>
              <span className="text-gray-500">{response.duration}ms</span>
              <span className="text-gray-500">{response.contentType}</span>
            </div>

            <div className="flex-1 flex flex-col gap-2">
              <label className="text-xs text-gray-500">Response Body</label>
              <pre className="flex-1 bg-gray-900 border border-gray-700 rounded p-3 font-mono text-xs text-blue-300 overflow-auto">
                {response.contentType.includes('json') ? formatJSON(JSON.parse(response.body || '{}')) : response.body}
              </pre>
            </div>
          </>
        ) : (
          <div className="flex-1 flex items-center justify-center text-gray-600">
            No response yet
          </div>
        )}
      </div>
    </div>
  );
};