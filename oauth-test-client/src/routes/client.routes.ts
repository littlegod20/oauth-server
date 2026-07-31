import axios from "axios";
import { Request, Response, Router } from "express";

const router = Router()

function escapeHtml(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
}

function renderSuccessScreen(responseData: unknown): string {
    const payload = responseData as {
        message?: string
        data?: { id?: string; email?: string; created_at?: string }
    }
    const user = payload?.data
    const jsonPreview = escapeHtml(JSON.stringify(responseData, null, 2))

    const profileFields = [
        user?.email && { label: 'Email', value: user.email },
        user?.id && { label: 'User ID', value: user.id },
        user?.created_at && {
            label: 'Member since',
            value: new Date(user.created_at).toLocaleDateString(undefined, {
                year: 'numeric',
                month: 'long',
                day: 'numeric',
            }),
        },
    ].filter((field): field is { label: string; value: string } => Boolean(field))

    const profileRows = profileFields
        .map(
            (field) => `
            <div class="profile-row">
                <dt>${escapeHtml(field.label)}</dt>
                <dd>${escapeHtml(field.value)}</dd>
            </div>`
        )
        .join('')

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Login successful</title>
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: linear-gradient(160deg, #ecfdf5 0%, #f8fafc 45%, #f1f5f9 100%);
            color: #0f172a;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
            line-height: 1.5;
        }

        .card {
            width: 100%;
            max-width: 480px;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 16px;
            box-shadow: 0 4px 6px -1px rgba(15, 23, 42, 0.06), 0 20px 40px -12px rgba(15, 23, 42, 0.12);
            overflow: hidden;
        }

        .card-header {
            padding: 2rem 2rem 1.25rem;
            text-align: center;
            border-bottom: 1px solid #f1f5f9;
        }

        .success-icon {
            width: 56px;
            height: 56px;
            margin: 0 auto 1rem;
            border-radius: 50%;
            background: linear-gradient(135deg, #059669, #10b981);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            font-size: 1.75rem;
            font-weight: 700;
        }

        .card-header h1 {
            font-size: 1.25rem;
            font-weight: 600;
            color: #0f172a;
            margin-bottom: 0.5rem;
        }

        .card-header p {
            font-size: 0.9375rem;
            color: #64748b;
        }

        .card-body {
            padding: 1.5rem 2rem;
        }

        .section-label {
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            margin-bottom: 0.75rem;
        }

        .profile-list {
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
            margin-bottom: 1.5rem;
        }

        .profile-row {
            display: flex;
            flex-direction: column;
            gap: 0.25rem;
            padding: 0.75rem;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
        }

        .profile-row dt {
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: #94a3b8;
        }

        .profile-row dd {
            font-size: 0.9375rem;
            color: #334155;
            word-break: break-all;
        }

        .response-block {
            margin: 0;
            padding: 1rem;
            background: #0f172a;
            border-radius: 10px;
            overflow-x: auto;
            font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
            font-size: 0.8125rem;
            line-height: 1.6;
            color: #e2e8f0;
            white-space: pre-wrap;
            word-break: break-word;
        }

        .card-footer {
            padding: 0 2rem 2rem;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 100%;
            padding: 0.75rem 1.25rem;
            border-radius: 10px;
            font-size: 0.9375rem;
            font-weight: 600;
            text-decoration: none;
            background: #4f46e5;
            color: #ffffff;
            transition: background 0.15s ease, box-shadow 0.15s ease;
        }

        .btn:hover {
            background: #4338ca;
            box-shadow: 0 4px 12px rgba(79, 70, 229, 0.35);
        }
    </style>
</head>
<body>
    <main class="card">
        <header class="card-header">
            <div class="success-icon" aria-hidden="true">&#10003;</div>
            <h1>Login successful</h1>
            <p>You have been authenticated via OAuth.</p>
        </header>

        <section class="card-body">
            ${
                profileRows
                    ? `<p class="section-label">Account details</p>
            <dl class="profile-list">${profileRows}</dl>`
                    : ''
            }
            <p class="section-label">API response</p>
            <pre class="response-block">${jsonPreview}</pre>
        </section>

        <footer class="card-footer">
            <a href="/oauth" class="btn">Sign in again</a>
        </footer>
    </main>
</body>
</html>`
}

// login with oauth
router.get('/oauth', (req:Request, res:Response)=>{
    res.redirect(`http://localhost:3000/api/v1/authorize?client_id=${process.env.CLIENT_ID}&redirect_uri=${process.env.CALLBACK_URL}&scope=read`)
})

router.get(
    '/callback',
    async (req:Request, res:Response)=>{
        const {code} = req.query

        if(!code){
            return res.status(401).json({message:'Missing authorization code'})
        }

       try {
            const token_result = await axios.post(`http://localhost:3000/api/v1/token`, 
                {
                    grant_type:'authorization_code',
                    code,
                    client_id: process.env.CLIENT_ID,
                    client_secret:process.env.CLIENT_SECRET,
                    redirect_uri: process.env.CALLBACK_URL
                },
                {
                    headers:{
                        "Content-Type":"application/json"
                    }
                }
            )

            const {access_token} = token_result.data

            const userData = await axios.get('http://localhost:3000/api/v1/userinfo',{
                headers:{
                    Authorization: `Bearer ${access_token}`
                }
            })
            
            res.send(renderSuccessScreen(userData.data))
       } catch (error) {
            console.error('OAuth flow failed', error)
            res.status(500).json({message: 'OAuth flow failed'})
       }
    }

)

export default router