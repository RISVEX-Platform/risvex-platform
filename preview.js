import { installAgentDiscovery } from './lib/agent-discovery.js';
import express from 'express';
const args=process.argv.slice(2),port=Number(args[args.indexOf('--port')+1]||process.env.PORT||3000);
const app=express();installAgentDiscovery(app);app.use(express.static('public'));app.listen(port,'0.0.0.0',()=>console.log('Preview ready on '+port));
