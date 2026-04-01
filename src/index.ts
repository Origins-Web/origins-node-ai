import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { createClient } from '@supabase/supabase-js';
import { GoogleGenerativeAI } from '@google/generative-ai';

dotenv.config();

const app = express();

// Advanced CORS setup
app.use(cors({
    origin: '*', // Restrict to your frontend URL in production
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '50mb' })); 

const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_KEY!);
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY!);

app.post('/api/triage', async (req, res) => {
    const { audit_id, raw_findings } = req.body;

    // Strict Validation: Ensure raw_findings is actually an array
    if (!audit_id || !Array.isArray(raw_findings)) {
        console.error("[NODE] Invalid payload received from Go engine.");
        return res.status(400).json({ error: "Missing audit_id or raw_findings is not a valid array." });
    }

    // Instantly acknowledge receipt so the Go engine can close its connection
    res.status(202).json({ message: "Data received, Triage pipeline initiated." });

    console.log(`[NODE] Payload received for Audit: ${audit_id}. Contains ${raw_findings.length} raw hits.`);

    try {
        // 1. Save raw findings immediately so the React UI Terminal can display them
        await supabase.from('security_audits').update({ 
            status: 'analyzing',
            raw_findings: raw_findings 
        }).eq('id', audit_id);

        // 2. THE SHORT CIRCUIT: If the target is completely secure, skip the AI processing!
        if (raw_findings.length === 0) {
            console.log(`[NODE] Audit ${audit_id} has 0 hits. Bypassing AI and marking as complete.`);
            await supabase.from('security_audits').update({
                status: 'completed',
                verified_vulnerabilities: [],
                noise_reduced_by: 0,
                completed_at: new Date().toISOString()
            }).eq('id', audit_id);
            return; 
        }

        console.log(`[NODE] Handing payload to Gemini 1.5 Flash for noise reduction...`);

        // 3. AI Triage Configuration
        const model = genAI.getGenerativeModel({ 
            model: "gemini-1.5-flash",
            generationConfig: {
                responseMimeType: "application/json", 
                temperature: 0.1, 
            }
        });

        const systemInstruction = `
        You are the Origins Sentinel Core, an elite cybersecurity AI. Review this raw DAST scan data. 
        Discard false positives (e.g., info-level headers, technology detection, irrelevant version matches). 
        Keep only actionable, verified vulnerabilities (e.g., outdated EOL software, exposed panels, CVEs).
        
        You MUST output a JSON object with this exact structure:
        {
            "verified_vulnerabilities": [
                {
                    "title": "Name of vulnerability",
                    "severity": "CRITICAL, HIGH, MEDIUM, or LOW",
                    "description": "2-sentence technical explanation of what was found.",
                    "remediation": "1-sentence specific guide on how to fix it."
                }
            ],
            "false_positives_filtered": <number of items you discarded>
        }`;

        const prompt = `${systemInstruction}\n\nRAW SCAN DATA:\n${JSON.stringify(raw_findings)}`;

        // 4. Execute AI Analysis
        const result = await model.generateContent(prompt);
        const aiOutputText = result.response.text();
        
        let aiOutput;
        try {
            aiOutput = JSON.parse(aiOutputText);
        } catch (parseError) {
            console.error("[NODE] Gemini returned malformed JSON:", aiOutputText);
            throw new Error("AI returned invalid JSON");
        }

        // 5. Save Final Polished Report to Supabase
        await supabase.from('security_audits').update({
            status: 'completed',
            verified_vulnerabilities: aiOutput.verified_vulnerabilities || [],
            noise_reduced_by: aiOutput.false_positives_filtered || 0,
            completed_at: new Date().toISOString()
        }).eq('id', audit_id);

        console.log(`[NODE] Audit ${audit_id} successfully processed & saved via Gemini.`);

    } catch (error) {
        console.error("[NODE] Triage Pipeline Error:", error);
        await supabase.from('security_audits').update({ status: 'failed' }).eq('id', audit_id);
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`[NODE] Origins Brain running on port ${PORT}`));