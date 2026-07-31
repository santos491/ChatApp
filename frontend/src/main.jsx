import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import { purgeLegacyChatStorage } from './services/chatSession'

  // C-07: purga temprana de historial legacy antes del primer render.
  purgeLegacyChatStorage();

  createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
